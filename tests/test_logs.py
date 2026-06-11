"""
Tests for logs.py - DateTimeEncoder, _with_retry, LogCollector (no real AWS).
All AWS calls are mocked; SQLite in-memory for save_to_db paths.
"""

import json
import os
import pytest
from datetime import datetime
from unittest.mock import patch, MagicMock

os.environ.setdefault('AWS_DEFAULT_REGION', 'us-east-1')
os.environ.setdefault('AWS_REGION', 'us-east-1')

from backend.connectors.aws.log_schema import (
    LogRecord, LogSource, LogAction, LogStatus, LogSeverity,
)


# helpers

def _make_record(
    source=LogSource.CLOUDTRAIL,
    action=LogAction.LOGIN,
    status=LogStatus.SUCCESS,
    severity=LogSeverity.INFO,
    service='iam',
    principal='arn:aws:iam::123:user/alice',
) -> LogRecord:
    return LogRecord(
        timestamp=datetime.utcnow().isoformat(),
        source=source,
        account='123456789012',
        region='us-east-1',
        service=service,
        action=action,
        status=status,
        severity=severity,
        resource_id='res-1',
        resource_type='ec2',
        principal=principal,
        principal_type='iam-user',
    )


# DateTimeEncoder

class TestDateTimeEncoder:

    def test_datetime_serialised_as_iso(self):
        from backend.connectors.aws.logs import DateTimeEncoder
        now = datetime(2026, 5, 7, 12, 0, 0)
        result = json.dumps({'ts': now}, cls=DateTimeEncoder)
        assert '2026-05-07T12:00:00' in result

    def test_non_datetime_falls_through(self):
        from backend.connectors.aws.logs import DateTimeEncoder
        result = json.dumps({'x': 42}, cls=DateTimeEncoder)
        assert result == '{"x": 42}'

    def test_unknown_type_serialised_as_str(self):
        from backend.connectors.aws.logs import DateTimeEncoder

        class _Weird:
            def __str__(self): return 'weird'

        result = json.dumps({'w': _Weird()}, cls=DateTimeEncoder)
        assert 'weird' in result

    def test_list_with_datetime(self):
        from backend.connectors.aws.logs import DateTimeEncoder
        ts = datetime(2026, 1, 1)
        result = json.dumps([ts], cls=DateTimeEncoder)
        assert '2026-01-01T00:00:00' in result


# _with_retry

class TestWithRetry:

    def test_success_first_try(self):
        from backend.connectors.aws.logs import _with_retry
        fn = MagicMock(return_value='ok')
        assert _with_retry(fn, retries=3) == 'ok'
        assert fn.call_count == 1

    def test_retries_on_exception(self):
        from backend.connectors.aws.logs import _with_retry
        fn = MagicMock(side_effect=[Exception('first'), Exception('second'), 'ok'])
        with patch('time.sleep'):
            result = _with_retry(fn, retries=3, delay=0.0)
        assert result == 'ok'
        assert fn.call_count == 3

    def test_raises_after_max_retries(self):
        from backend.connectors.aws.logs import _with_retry
        fn = MagicMock(side_effect=Exception('always fails'))
        with patch('time.sleep'), pytest.raises(Exception, match='always fails'):
            _with_retry(fn, retries=3, delay=0.0)
        assert fn.call_count == 3

    def test_single_attempt_raises_immediately(self):
        from backend.connectors.aws.logs import _with_retry
        fn = MagicMock(side_effect=Exception('boom'))
        with pytest.raises(Exception, match='boom'):
            _with_retry(fn, retries=1)
        assert fn.call_count == 1

    def test_sleep_called_between_retries(self):
        from backend.connectors.aws.logs import _with_retry
        fn = MagicMock(side_effect=[Exception('a'), Exception('b'), 'done'])
        with patch('time.sleep') as mock_sleep:
            _with_retry(fn, retries=3, delay=1.0)
        # Should have slept twice (after attempt 0 and 1)
        assert mock_sleep.call_count == 2


# LogCollector construction

class TestLogCollectorInit:

    def test_all_records_starts_empty(self):
        from backend.connectors.aws.logs import LogCollector
        with patch('boto3.client', return_value=MagicMock()):
            collector = LogCollector()
        assert collector.all_records == []

    def test_environment_set(self):
        from backend.connectors.aws.logs import LogCollector
        with patch('boto3.client', return_value=MagicMock()):
            collector = LogCollector()
        assert isinstance(collector.environment, str)
        assert len(collector.environment) > 0

    def test_region_set(self):
        from backend.connectors.aws.logs import LogCollector
        with patch('boto3.client', return_value=MagicMock()):
            collector = LogCollector()
        assert isinstance(collector.region, str)


# LogCollector.get_summary

class TestLogCollectorGetSummary:

    def _make_collector(self):
        from backend.connectors.aws.logs import LogCollector
        with patch('boto3.client', return_value=MagicMock()):
            return LogCollector()

    def test_empty_records_returns_zero_total(self):
        c = self._make_collector()
        s = c.get_summary()
        assert s['total'] == 0
        assert s['by_source'] == {}
        assert s['by_severity'] == {}

    def test_empty_has_environment_key(self):
        c = self._make_collector()
        s = c.get_summary()
        assert 'environment' in s

    def test_single_record_counted(self):
        c = self._make_collector()
        c.all_records = [_make_record()]
        s = c.get_summary()
        assert s['total'] == 1
        assert s['by_source'].get('cloudtrail') == 1

    def test_multiple_severities_counted(self):
        c = self._make_collector()
        c.all_records = [
            _make_record(severity=LogSeverity.INFO),
            _make_record(severity=LogSeverity.HIGH),
            _make_record(severity=LogSeverity.HIGH),
            _make_record(severity=LogSeverity.CRITICAL),
        ]
        s = c.get_summary()
        assert s['by_severity']['high'] == 2
        assert s['by_severity']['critical'] == 1
        assert s['by_severity']['info'] == 1

    def test_by_service_counted(self):
        c = self._make_collector()
        c.all_records = [
            _make_record(service='iam'),
            _make_record(service='iam'),
            _make_record(service='ec2'),
        ]
        s = c.get_summary()
        assert s['by_service']['iam'] == 2
        assert s['by_service']['ec2'] == 1

    def test_by_status_counted(self):
        c = self._make_collector()
        c.all_records = [
            _make_record(status=LogStatus.SUCCESS),
            _make_record(status=LogStatus.FAILURE),
            _make_record(status=LogStatus.FAILURE),
        ]
        s = c.get_summary()
        assert s['by_status']['success'] == 1
        assert s['by_status']['failure'] == 2

    def test_multiple_sources(self):
        c = self._make_collector()
        c.all_records = [
            _make_record(source=LogSource.CLOUDTRAIL),
            _make_record(source=LogSource.VPC_FLOW),
            _make_record(source=LogSource.CLOUDWATCH),
        ]
        s = c.get_summary()
        assert s['by_source']['cloudtrail'] == 1
        assert s['by_source']['vpc_flow'] == 1
        assert s['by_source']['cloudwatch'] == 1


# LogCollector.save_to_db

class TestLogCollectorSaveToDb:

    def _make_collector(self):
        from backend.connectors.aws.logs import LogCollector
        with patch('boto3.client', return_value=MagicMock()):
            return LogCollector()

    def test_empty_records_returns_zero(self):
        c = self._make_collector()
        assert c.save_to_db([]) == 0

    def test_none_records_uses_all_records_empty(self):
        c = self._make_collector()
        c.all_records = []
        assert c.save_to_db(None) == 0

    def test_saves_records_via_sqlite(self):
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from backend.api.models import Base

        engine = create_engine('sqlite:///:memory:', connect_args={'check_same_thread': False})
        Base.metadata.create_all(engine)
        Session = sessionmaker(bind=engine)

        c = self._make_collector()
        records = [_make_record(), _make_record(severity=LogSeverity.HIGH)]

        with patch('sqlalchemy.create_engine', return_value=engine), \
             patch('sqlalchemy.orm.sessionmaker', return_value=Session):
            count = c.save_to_db(records)
        assert count == 2

    def test_db_error_returns_zero(self):
        c = self._make_collector()
        records = [_make_record()]
        with patch('sqlalchemy.create_engine', side_effect=Exception('no DB')):
            result = c.save_to_db(records)
        assert result == 0

    def test_timestamp_string_parsed(self):
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from backend.api.models import Base

        engine = create_engine('sqlite:///:memory:', connect_args={'check_same_thread': False})
        Base.metadata.create_all(engine)
        Session = sessionmaker(bind=engine)

        c = self._make_collector()
        rec = _make_record()
        rec.timestamp = '2026-05-07T10:00:00'  # string ISO timestamp

        with patch('sqlalchemy.create_engine', return_value=engine), \
             patch('sqlalchemy.orm.sessionmaker', return_value=Session):
            count = c.save_to_db([rec])
        assert count == 1


# LogCollector.save_to_file

class TestLogCollectorSaveToFile:

    def _make_collector(self):
        from backend.connectors.aws.logs import LogCollector
        with patch('boto3.client', return_value=MagicMock()):
            return LogCollector()

    def test_empty_records_returns_none(self):
        c = self._make_collector()
        assert c.save_to_file([]) is None

    def test_writes_file_returns_filename(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        c = self._make_collector()
        records = [_make_record()]
        filename = c.save_to_file(records)
        assert filename is not None
        assert filename.endswith('.json')

    def test_file_contains_valid_json(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        c = self._make_collector()
        records = [_make_record()]
        filename = c.save_to_file(records)
        with open(filename) as f:
            data = json.load(f)
        assert 'records' in data or 'source' in data or isinstance(data, dict)


# LogCollector.collect_all

class TestLogCollectorCollectAll:

    def _make_collector(self):
        from backend.connectors.aws.logs import LogCollector
        with patch('boto3.client', return_value=MagicMock()):
            return LogCollector()

    def test_collect_all_returns_list(self):
        c = self._make_collector()
        with patch('backend.connectors.aws.logs.CloudTrailCollector') as ct, \
             patch('backend.connectors.aws.logs.VPCFlowCollector') as vpc, \
             patch('backend.connectors.aws.logs.CloudWatchCollector') as cw, \
             patch('backend.connectors.aws.logs.LogConfig.get_enabled_sources',
                   return_value=['cloudtrail', 'vpc_flow', 'cloudwatch']):
            ct.return_value.collect_events.return_value = []
            vpc.return_value.collect_logs.return_value = []
            cw.return_value.collect_logs.return_value = []
            result = c.collect_all()
        assert isinstance(result, list)

    def test_collect_all_aggregates_records(self):
        c = self._make_collector()
        r1 = _make_record()
        r2 = _make_record(severity=LogSeverity.CRITICAL)
        with patch('backend.connectors.aws.logs.CloudTrailCollector') as ct, \
             patch('backend.connectors.aws.logs.VPCFlowCollector') as vpc, \
             patch('backend.connectors.aws.logs.CloudWatchCollector') as cw, \
             patch('backend.connectors.aws.logs.LogConfig.get_enabled_sources',
                   return_value=['cloudtrail', 'vpc_flow', 'cloudwatch']):
            ct.return_value.collect_events.return_value = [r1]
            vpc.return_value.collect_logs.return_value = [r2]
            cw.return_value.collect_logs.return_value = []
            result = c.collect_all()
        assert len(result) == 2
        assert c.all_records is result

    def test_cloudtrail_exception_logged_gracefully(self):
        c = self._make_collector()
        with patch('backend.connectors.aws.logs.CloudTrailCollector') as ct, \
             patch('backend.connectors.aws.logs.LogConfig.get_enabled_sources',
                   return_value=['cloudtrail']):
            ct.return_value.collect_events.side_effect = Exception('AWS error')
            result = c.collect_all()
        assert result == []

    def test_vpc_exception_does_not_crash(self):
        c = self._make_collector()
        r1 = _make_record()
        with patch('backend.connectors.aws.logs.CloudTrailCollector') as ct, \
             patch('backend.connectors.aws.logs.VPCFlowCollector') as vpc, \
             patch('backend.connectors.aws.logs.LogConfig.get_enabled_sources',
                   return_value=['cloudtrail', 'vpc_flow']):
            ct.return_value.collect_events.return_value = [r1]
            vpc.return_value.collect_logs.side_effect = Exception('VPC error')
            result = c.collect_all()
        assert result == [r1]

    def test_guardduty_only_called_when_enabled(self):
        c = self._make_collector()
        with patch('backend.connectors.aws.logs.GuardDutyCollector') as gd, \
             patch('backend.connectors.aws.logs.LogConfig.get_enabled_sources',
                   return_value=['guardduty']), \
             patch('backend.connectors.aws.logs.LogConfig.is_guardduty_enabled',
                   return_value=True):
            gd.return_value.collect_findings.return_value = []
            c.collect_all()
        gd.assert_called_once()

    def test_guardduty_skipped_when_flag_false(self):
        c = self._make_collector()
        with patch('backend.connectors.aws.logs.GuardDutyCollector') as gd, \
             patch('backend.connectors.aws.logs.LogConfig.get_enabled_sources',
                   return_value=['guardduty']), \
             patch('backend.connectors.aws.logs.LogConfig.is_guardduty_enabled',
                   return_value=False):
            c.collect_all()
        gd.assert_not_called()

    def test_collect_all_resets_previous_records(self):
        c = self._make_collector()
        c.all_records = [_make_record(), _make_record()]  # pre-populate
        with patch('backend.connectors.aws.logs.LogConfig.get_enabled_sources',
                   return_value=[]):
            result = c.collect_all()
        assert result == []
