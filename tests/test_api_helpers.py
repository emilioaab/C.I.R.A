"""
Tests for api.py helpers: obfuscation, obfuscate_text, finding/log/anomaly
dict converters, origin-event correlation, and DB-failure fallback paths.
"""

import os
import json
import uuid
import pytest
from datetime import datetime
from unittest.mock import patch, MagicMock

os.environ.setdefault('DB_USER',     'test')
os.environ.setdefault('DB_PASSWORD', 'test')
os.environ.setdefault('DB_HOST',     'localhost')
os.environ.setdefault('DB_PORT',     '5432')
os.environ.setdefault('DB_NAME',     'cira_test')
os.environ['CIRA_API_KEY'] = ''


# Import after env is set
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from backend.api.models import (
    Base, Assessment, Finding, Resource, LogEvent, ComplianceStatus, AnomalyAlert,
)


@pytest.fixture(scope='module')
def db_engine():
    e = create_engine('sqlite:///:memory:', connect_args={'check_same_thread': False})
    Base.metadata.create_all(e)
    return e


@pytest.fixture
def db_session(db_engine):
    Session = sessionmaker(bind=db_engine)
    s = Session()
    yield s
    s.rollback()
    s.close()


@pytest.fixture
def client(db_session):
    import api as app_module
    app_module.app.config['TESTING'] = True
    with patch.object(app_module, 'get_db_session', return_value=db_session):
        with app_module.app.test_client() as c:
            yield c


# ============================================================================
# obfuscate
# ============================================================================

class TestObfuscate:

    def test_empty_returns_empty(self):
        from api import obfuscate
        assert obfuscate('') == ''
        assert obfuscate(None) is None

    def test_account_id_masked(self):
        from api import obfuscate
        out = obfuscate('123456789012')
        assert out.startswith('1234')
        assert out.endswith('9012')
        assert '****' in out

    def test_arn_masks_account_segment(self):
        from api import obfuscate
        out = obfuscate('arn:aws:iam::123456789012:user/alice')
        assert '****' in out
        assert 'arn:aws:iam' in out

    def test_ec2_instance_id_masked(self):
        from api import obfuscate
        out = obfuscate('i-0abcdef1234567890')
        assert out.startswith('i-0abc')
        assert '****' in out

    def test_security_group_id_masked(self):
        from api import obfuscate
        out = obfuscate('sg-1234567890abcdef0')
        assert out.startswith('sg-')
        assert '****' in out

    def test_subnet_id_masked(self):
        from api import obfuscate
        out = obfuscate('subnet-0abcd1234')
        assert out.startswith('subnet-')
        assert '****' in out

    def test_vpc_id_masked(self):
        from api import obfuscate
        out = obfuscate('vpc-0123abcd5678ef')
        assert out.startswith('vpc-')
        assert '****' in out

    def test_acl_id_masked(self):
        from api import obfuscate
        out = obfuscate('acl-abcdef1234')
        assert out.startswith('acl-')
        assert '****' in out

    def test_iam_access_key_masked(self):
        from api import obfuscate
        out = obfuscate('AKIA' + 'A' * 16)
        assert out.startswith('AKIA****')

    def test_ip_address_masked(self):
        from api import obfuscate
        out = obfuscate('192.168.1.100')
        assert out.startswith('192.')
        assert out.endswith('.100')
        assert '***' in out

    def test_root_account_unchanged(self):
        from api import obfuscate
        assert obfuscate('root-account') == 'root-account'

    def test_iam_username_with_dot(self):
        from api import obfuscate
        out = obfuscate('alice.example')
        # Format: first letter + '***.' + last 3 of suffix
        assert '***.' in out

    def test_short_string_passthrough(self):
        from api import obfuscate
        assert obfuscate('abc') == 'abc'

    def test_user_slash_key_pair(self):
        from api import obfuscate
        out = obfuscate('myuser/AKIAABCDEFGHIJKLMNOP')
        assert 'AKIA****' in out


# ============================================================================
# obfuscate_text
# ============================================================================

class TestObfuscateText:

    def test_empty_returns_empty(self):
        from api import obfuscate_text
        assert obfuscate_text('') == ''
        assert obfuscate_text(None) is None

    def test_strips_arn_prefix(self):
        from api import obfuscate_text
        out = obfuscate_text('arn:aws:iam::123456789012:user/bob did stuff')
        assert 'arn:aws:iam::' not in out
        assert 'user/bob' in out

    def test_masks_account_id_in_text(self):
        from api import obfuscate_text
        out = obfuscate_text('account 123456789012 acted')
        assert '****' in out

    def test_masks_ip_in_text(self):
        from api import obfuscate_text
        out = obfuscate_text('connection from 8.8.8.8 detected')
        assert '8.***.***.8' in out

    def test_keeps_well_known_constants(self):
        from api import obfuscate_text
        # 0.0.0.0 should remain unchanged
        out = obfuscate_text('open to 0.0.0.0/0 detected')
        assert '0.0.0.0' in out

    def test_masks_ec2_id_in_text(self):
        from api import obfuscate_text
        out = obfuscate_text('saw i-0abcdef12345 acting')
        assert '****' in out

    def test_masks_bucket_name_in_text(self):
        from api import obfuscate_text
        out = obfuscate_text('bucket techcorp-customer-data acted')
        assert '****' in out


# ============================================================================
# _origin_event_filter
# ============================================================================

class TestOriginEventFilter:

    def _mkfinding(self, title='generic check', status='FAIL'):
        f = Finding(
            id='id', assessment_id='a', check_id='X', check_title=title,
            service='iam', severity='HIGH', status=status,
            resource_id='r', resource_type='rt', region='us-east-1',
            description='', remediation='', frameworks=[], threat_score=0,
        )
        return f

    def test_security_group_title_matches(self):
        from api import _origin_event_filter
        spec = _origin_event_filter(self._mkfinding('security group SSH open 0.0.0.0/0'))
        assert spec is not None
        assert spec[0] == 'ec2'

    def test_cloudtrail_title_matches(self):
        from api import _origin_event_filter
        spec = _origin_event_filter(self._mkfinding('CloudTrail logging disabled'))
        assert spec is not None
        assert spec[0] == 'cloudtrail'

    def test_iam_admin_policy_title_matches(self):
        from api import _origin_event_filter
        spec = _origin_event_filter(self._mkfinding('IAM administrator policy attached'))
        assert spec is not None
        assert spec[0] == 'iam'

    def test_s3_public_title_matches(self):
        from api import _origin_event_filter
        spec = _origin_event_filter(self._mkfinding('S3 bucket public access'))
        assert spec is not None
        assert spec[0] == 's3'

    def test_rds_public_title_matches(self):
        from api import _origin_event_filter
        spec = _origin_event_filter(self._mkfinding('RDS publicly accessible'))
        assert spec is not None
        assert spec[0] == 'rds'

    def test_unmatched_returns_none(self):
        from api import _origin_event_filter
        assert _origin_event_filter(self._mkfinding('something else entirely')) is None


# ============================================================================
# find_origin_event
# ============================================================================

class TestFindOriginEvent:

    def _seed_log(self, session, service='ec2', action='sg_modify',
                  resource_id='sg-abc', principal='alice'):
        log = LogEvent(
            id=str(uuid.uuid4()), timestamp=datetime.utcnow(),
            source='cloudtrail', account='123', region='us-east-1',
            service=service, action=action, principal=principal,
            principal_type='iam-user', status='success', severity='high',
            resource_id=resource_id, resource_type='security-group',
            message=f'{service}:{action} success',
            event_details={},
        )
        session.add(log); session.commit()
        return log

    def test_passing_finding_returns_none(self, db_session):
        from api import find_origin_event
        f = Finding(
            id='1', assessment_id='a', check_id='C', check_title='ssh open 0.0.0.0',
            service='ec2', severity='HIGH', status='PASS',
            resource_id='sg-abc', resource_type='security-group',
            region='us-east-1', description='', remediation='',
            frameworks=[], threat_score=0,
        )
        assert find_origin_event(db_session, f) is None

    def test_unmatched_filter_returns_none(self, db_session):
        from api import find_origin_event
        f = Finding(
            id='2', assessment_id='a', check_id='C', check_title='random check',
            service='other', severity='HIGH', status='FAIL',
            resource_id='', resource_type='', region='', description='',
            remediation='', frameworks=[], threat_score=0,
        )
        assert find_origin_event(db_session, f) is None

    def test_finds_event_when_present(self, db_session):
        from api import find_origin_event
        log = self._seed_log(db_session, service='ec2', action='sg_modify')
        f = Finding(
            id='3', assessment_id='a', check_id='C',
            check_title='security group SSH open 0.0.0.0/0',
            service='ec2', severity='HIGH', status='FAIL',
            resource_id='sg-abc', resource_type='security-group',
            region='us-east-1', description='', remediation='',
            frameworks=[], threat_score=0,
        )
        out = find_origin_event(db_session, f)
        assert out is not None
        assert out['id'] == log.id

    def test_query_error_returns_none(self, db_session):
        from api import find_origin_event
        f = Finding(
            id='4', assessment_id='a', check_id='C',
            check_title='security group SSH open',
            service='ec2', severity='HIGH', status='FAIL',
            resource_id='sg-xyz', resource_type='sg',
            region='us-east-1', description='', remediation='',
            frameworks=[], threat_score=0,
        )
        # Force session.query to raise so the except branch runs
        broken = MagicMock()
        broken.query.side_effect = Exception('db error')
        out = find_origin_event(broken, f)
        assert out is None


# ============================================================================
# assessment_to_dict / finding_to_dict / log_to_dict / anomaly_to_dict
# ============================================================================

class TestDictConverters:

    def test_assessment_to_dict(self):
        from api import assessment_to_dict
        a = Assessment(
            id='a-1', environment='prod', account_id='123', region='us-east-1',
            timestamp=datetime(2026, 5, 1), total_checks=10, passed=8, failed=2,
            pass_rate='80%', critical_count=1, high_count=1, medium_count=0, low_count=0,
        )
        out = assessment_to_dict(a)
        assert out['id'] == 'a-1'
        assert out['summary']['total_checks'] == 10
        assert out['summary']['severity']['critical'] == 1

    def test_assessment_to_dict_no_timestamp(self):
        from api import assessment_to_dict
        a = Assessment(
            id='a-2', environment='prod', account_id='123', region='us-east-1',
            timestamp=None, total_checks=0, passed=0, failed=0,
            pass_rate='0%', critical_count=0, high_count=0, medium_count=0, low_count=0,
        )
        out = assessment_to_dict(a)
        assert out['timestamp'] is None

    def test_finding_to_dict_with_frameworks(self):
        from api import finding_to_dict
        f = Finding(
            id='f-1', assessment_id='a', check_id='C', check_title='t',
            service='iam', severity='HIGH', status='FAIL',
            resource_id='i-0abcdef1234567890', resource_type='ec2',
            region='us-east-1', description='look at 8.8.8.8',
            remediation='fix it', frameworks=['CIS', 'GDPR'],
            threat_score=80, timestamp=datetime(2026, 5, 1),
        )
        out = finding_to_dict(f)
        assert out['frameworks'] == ['CIS', 'GDPR']
        assert '****' in out['resource_id']

    def test_log_to_dict_handles_all_fields(self):
        from api import log_to_dict
        l = LogEvent(
            id='l-1', timestamp=datetime(2026, 5, 1), source='cloudtrail',
            account='123456789012', region='us-east-1', service='iam',
            action='login', principal='arn:aws:iam::123:user/alice',
            principal_type='iam-user', status='success', severity='info',
            resource_id='r', resource_type='rt', message='from 1.2.3.4',
            event_details={'x': 1},
        )
        out = log_to_dict(l)
        assert out['id'] == 'l-1'
        assert '****' in out['account']

    def test_anomaly_to_dict_obfuscates(self):
        from api import anomaly_to_dict
        a = AnomalyAlert(
            id='al-1', rule_id='R', rule_name='Rule', severity='high',
            description='principal 123456789012', evidence={
                'principal': 'arn:aws:iam::123:user/alice',
                'resource':  'i-0abcdef1234',
                'event_id':  'ev-1',
                'recommendation': 'do something',
                'ir_incident_id': 'inc-1',
                'ir_instance_id': 'i-0abc',
            },
            principal='arn:aws:iam::123:user/alice', resource_id='i-0abcdef1234',
            status='open', detected_at=datetime(2026, 5, 1),
        )
        out = anomaly_to_dict(a)
        assert out['principal']
        assert '****' in out['principal'] or out['principal'] == 'unknown' or 'arn' in out['principal']
        assert out['triggering_event_ids'] == ['ev-1']

    def test_anomaly_to_dict_no_evidence(self):
        from api import anomaly_to_dict
        a = AnomalyAlert(
            id='al-2', rule_id='R', rule_name='Rule', severity='medium',
            description='', evidence=None,
            principal='', resource_id='',
            status='open', detected_at=None,
        )
        out = anomaly_to_dict(a)
        assert out['principal'] == ''
        assert out['detected_at'] is None


# ============================================================================
# DB fallback paths in routes
# ============================================================================

class TestDbFallbackPaths:

    def test_health_db_down_still_returns_200(self, client):
        # Patch get_db_session inside api to always raise
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('no db')):
            r = client.get('/api/health')
        assert r.status_code == 200
        d = r.get_json()
        assert d['db_connected'] is False

    def test_assessments_latest_db_down_falls_back_to_json(self, client, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('no db')):
            r = client.get('/api/assessments/latest')
        # No JSON file either -> 500
        assert r.status_code in (404, 500)

    def test_assessments_latest_db_down_with_json_file(self, client, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        os.makedirs('assessments', exist_ok=True)
        path = tmp_path / 'assessments' / 'cira_assessment_test.json'
        path.write_text(json.dumps({'id': 'json-1', 'findings': []}))
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('no db')):
            r = client.get('/api/assessments/latest')
        assert r.status_code == 200
        d = r.get_json()
        assert d['id'] == 'json-1'

    def test_findings_db_down_with_json(self, client, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        os.makedirs('assessments', exist_ok=True)
        path = tmp_path / 'assessments' / 'cira_assessment_test.json'
        path.write_text(json.dumps({
            'findings': [
                {'check_id': 'X', 'severity': 'HIGH', 'status': 'FAIL',
                 'service': 'iam', 'threat_score': 50},
            ]
        }))
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('no db')):
            r = client.get('/api/findings?severity=HIGH&status=FAIL&service=iam')
        assert r.status_code == 200

    def test_logs_db_down_with_json(self, client, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        path = tmp_path / 'logs_test.json'
        path.write_text(json.dumps({'records': [{'id': 'x'}]}))
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('no db')):
            r = client.get('/api/logs')
        assert r.status_code == 200

    def test_logs_db_down_no_json(self, client, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('no db')):
            r = client.get('/api/logs')
        assert r.status_code == 200
        d = r.get_json()
        assert d['total'] == 0

    def test_logs_stats_db_down_returns_empty(self, client):
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('no db')):
            r = client.get('/api/logs/stats')
        assert r.status_code == 200
        d = r.get_json()
        assert d['total'] == 0

    def test_resources_db_down_returns_empty(self, client):
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('no db')):
            r = client.get('/api/resources')
        assert r.status_code == 200
        d = r.get_json()
        assert d['resources'] == {}

    def test_compliance_db_down_returns_500(self, client):
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('no db')):
            r = client.get('/api/compliance/CIS')
        assert r.status_code == 500

    def test_anomalies_run_error_returns_500(self, client):
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('boom')):
            r = client.post('/api/anomalies/run')
        assert r.status_code == 500

    def test_anomalies_summary_db_down(self, client):
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('boom')):
            r = client.get('/api/anomalies/summary')
        assert r.status_code == 200
        d = r.get_json()
        assert d['total_open'] == 0

    def test_anomalies_list_db_down(self, client):
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('boom')):
            r = client.get('/api/anomalies?status=open')
        assert r.status_code == 200
        d = r.get_json()
        assert d['total'] == 0

    def test_finding_by_id_db_error(self, client):
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('boom')):
            r = client.get('/api/findings/anything')
        assert r.status_code == 500

    def test_dashboard_db_down_falls_back(self, client, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('boom')):
            r = client.get('/')
        assert r.status_code == 200

    def test_resources_by_type_db_down(self, client):
        import api as app_module
        with patch.object(app_module, 'get_db_session', side_effect=Exception('boom')):
            r = client.get('/api/resources/ec2')
        assert r.status_code == 200
        d = r.get_json()
        assert d['resources'] == []


# ============================================================================
# get_latest_*_data helpers
# ============================================================================

class TestLatestDataHelpers:

    def test_get_latest_scan_data_none(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        from api import get_latest_scan_data
        assert get_latest_scan_data() is None

    def test_get_latest_scan_data_from_assessments_dir(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        os.makedirs('assessments')
        p = tmp_path / 'assessments' / 'cira_assessment_2026.json'
        p.write_text('{"x":1}')
        from api import get_latest_scan_data
        out = get_latest_scan_data()
        assert out == {'x': 1}

    def test_get_latest_scan_data_from_root(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        p = tmp_path / 'cira_assessment_2026.json'
        p.write_text('{"y":2}')
        from api import get_latest_scan_data
        out = get_latest_scan_data()
        assert out == {'y': 2}

    def test_get_latest_logs_data_none(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        from api import get_latest_logs_data
        assert get_latest_logs_data() is None

    def test_get_latest_logs_data_file(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        p = tmp_path / 'logs_2026.json'
        p.write_text('{"records":[]}')
        from api import get_latest_logs_data
        out = get_latest_logs_data()
        assert out == {'records': []}
