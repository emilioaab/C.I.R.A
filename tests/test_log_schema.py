"""
Tests for log normalization schema (LogRecord, enums, LogBatch).
No AWS credentials or DB required.
"""

import pytest
from datetime import datetime
from backend.connectors.aws.log_schema import (
    LogRecord, LogBatch, LogSource, LogAction, LogStatus, LogSeverity,
    create_log_record,
)


# ── Fixtures ──────────────────────────────────────────────────────────────────

def make_record(**kwargs):
    defaults = dict(
        timestamp=datetime.utcnow().isoformat(),
        source=LogSource.CLOUDTRAIL,
        account='123456789012',
        region='us-east-1',
        service='iam',
        action=LogAction.CREATE,
        status=LogStatus.SUCCESS,
        severity=LogSeverity.MEDIUM,
        resource_id='user-alice',
        resource_type='iam-user',
        principal='arn:aws:iam::123456789012:user/admin',
        principal_type='iam-user',
        message='CreateUser succeeded',
    )
    defaults.update(kwargs)
    return LogRecord(**defaults)


# ── LogRecord creation ─────────────────────────────────────────────────────────

class TestLogRecord:

    def test_basic_creation(self):
        rec = make_record()
        assert rec.account == '123456789012'
        assert rec.service == 'iam'
        assert rec.source  == LogSource.CLOUDTRAIL
        assert rec.action  == LogAction.CREATE
        assert rec.status  == LogStatus.SUCCESS

    def test_defaults_set_by_post_init(self):
        rec = make_record()
        assert rec.raw         == {}
        assert rec.ingested_at is not None

    def test_optional_fields_default_to_none(self):
        rec = make_record()
        assert rec.src_ip       is None
        assert rec.dst_ip       is None
        assert rec.user_agent   is None
        assert rec.error_code   is None
        assert rec.response_code is None

    def test_to_dict_returns_string_enums(self):
        rec = make_record()
        d = rec.to_dict()
        assert d['source']   == 'cloudtrail'
        assert d['action']   == 'create'
        assert d['status']   == 'success'
        assert d['severity'] == 'medium'

    def test_to_dict_contains_all_fields(self):
        rec = make_record()
        d = rec.to_dict()
        for field in ('timestamp', 'source', 'account', 'region', 'service',
                      'action', 'status', 'severity', 'resource_id', 'principal', 'message'):
            assert field in d

    def test_optional_network_fields(self):
        rec = make_record(src_ip='1.2.3.4', dst_ip='5.6.7.8')
        assert rec.src_ip == '1.2.3.4'
        assert rec.dst_ip == '5.6.7.8'

    def test_raw_field_preserved(self):
        raw = {'eventId': 'abc123', 'extra': True}
        rec = make_record(raw=raw)
        assert rec.raw == raw


# ── Enum values ────────────────────────────────────────────────────────────────

class TestEnums:

    def test_log_source_values(self):
        assert LogSource.CLOUDTRAIL == 'cloudtrail'
        assert LogSource.VPC_FLOW   == 'vpc_flow'
        assert LogSource.CLOUDWATCH == 'cloudwatch'
        assert LogSource.S3_ACCESS  == 's3_access'

    def test_log_action_values(self):
        assert LogAction.LOGIN   == 'login'
        assert LogAction.CREATE  == 'create'
        assert LogAction.DELETE  == 'delete'
        assert LogAction.MODIFY  == 'modify'
        assert LogAction.ACCEPTED == 'accepted'
        assert LogAction.REJECTED == 'rejected'

    def test_log_status_values(self):
        assert LogStatus.SUCCESS == 'success'
        assert LogStatus.FAILURE == 'failure'
        assert LogStatus.UNKNOWN == 'unknown'

    def test_log_severity_values(self):
        assert LogSeverity.INFO     == 'info'
        assert LogSeverity.LOW      == 'low'
        assert LogSeverity.MEDIUM   == 'medium'
        assert LogSeverity.HIGH     == 'high'
        assert LogSeverity.CRITICAL == 'critical'


# ── LogBatch ───────────────────────────────────────────────────────────────────

class TestLogBatch:

    def test_batch_count(self):
        records = [make_record() for _ in range(5)]
        batch = LogBatch(source=LogSource.CLOUDTRAIL, records=records)
        assert batch.count == 5

    def test_batch_to_dict(self):
        records = [make_record()]
        batch = LogBatch(source=LogSource.CLOUDTRAIL, records=records)
        d = batch.to_dict()
        assert d['source']  == 'cloudtrail'
        assert d['count']   == 1
        assert len(d['records']) == 1

    def test_empty_batch(self):
        batch = LogBatch(source=LogSource.VPC_FLOW, records=[])
        assert batch.count == 0
        assert batch.to_dict()['records'] == []


# ── Factory function ───────────────────────────────────────────────────────────

class TestCreateLogRecord:

    def test_factory_creates_valid_record(self):
        rec = create_log_record(
            timestamp=datetime.utcnow().isoformat(),
            source=LogSource.CLOUDTRAIL,
            account='111',
            region='eu-west-1',
            service='s3',
            action=LogAction.DELETE,
            status=LogStatus.FAILURE,
            severity=LogSeverity.HIGH,
            resource_id='my-bucket',
            resource_type='s3-bucket',
            principal='arn:aws:iam::111:user/eve',
            principal_type='iam-user',
            message='DeleteBucket failed',
        )
        assert rec.service  == 's3'
        assert rec.action   == LogAction.DELETE
        assert rec.status   == LogStatus.FAILURE
        assert rec.severity == LogSeverity.HIGH
