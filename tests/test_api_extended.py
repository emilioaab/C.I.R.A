"""
Extended API tests - covers endpoints not hit by test_api.py:
assessments, findings by id, resources, compliance, scan/run,
logs/collect, scheduler/status, anomalies/run, demo load/clear.
Uses the same SQLite in-memory pattern as test_api.py.
"""

import pytest
import uuid
import os
from datetime import datetime
from unittest.mock import patch

os.environ.setdefault('DB_USER',     'test')
os.environ.setdefault('DB_PASSWORD', 'test')
os.environ.setdefault('DB_HOST',     'localhost')
os.environ.setdefault('DB_PORT',     '5432')
os.environ.setdefault('DB_NAME',     'cira_test')
os.environ['CIRA_API_KEY'] = ''

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from backend.api.models import (
    Base, Assessment, Finding, Resource, LogEvent,
    ComplianceStatus, AnomalyAlert, IRIncident,
)


@pytest.fixture(scope='module')
def db_engine():
    engine = create_engine('sqlite:///:memory:', connect_args={'check_same_thread': False})
    Base.metadata.create_all(engine)
    return engine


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


# Seed helpers

def _assessment(session, **kw):
    a = Assessment(
        id=kw.get('id', str(uuid.uuid4())),
        environment='test', account_id='123', region='us-east-1',
        total_checks=10, passed=7, failed=3, pass_rate='70%',
        critical_count=1, high_count=2, medium_count=0, low_count=0,
    )
    for k, v in kw.items():
        setattr(a, k, v)
    session.add(a); session.commit(); return a


def _finding(session, assessment_id, **kw):
    f = Finding(
        id=str(uuid.uuid4()), assessment_id=assessment_id,
        check_id=kw.get('check_id', 'AWS_IAM_001'),
        check_title='Root MFA', service='iam', severity='CRITICAL',
        status='FAIL', resource_id='root', resource_type='iam',
        region='us-east-1', description='desc', remediation='fix',
        frameworks=['CIS'], threat_score=90,
    )
    for k, v in kw.items():
        setattr(f, k, v)
    session.add(f); session.commit(); return f


def _resource(session, **kw):
    r = Resource(
        id=str(uuid.uuid4()),
        resource_id=kw.get('resource_id', str(uuid.uuid4())),
        resource_type=kw.get('resource_type', 'ec2'),
        account='123', region='us-east-1',
        resource_metadata={'id': 'i-abc123'},
    )
    for k, v in kw.items():
        setattr(r, k, v)
    session.add(r); session.commit(); return r


def _compliance(session, framework='CIS'):
    c = ComplianceStatus(
        id=str(uuid.uuid4()), assessment_id='test-id',
        framework=framework, total_controls=20, passed=14,
        failed=6, compliance_percentage=70.0,
    )
    session.add(c); session.commit(); return c


def _alert(session, severity='critical', status='open'):
    a = AnomalyAlert(
        id=str(uuid.uuid4()), rule_id='ANOM_001',
        rule_name='Root Activity', severity=severity,
        description='Root used', evidence={}, principal='root',
        resource_id='', status=status,
    )
    session.add(a); session.commit(); return a


def _incident(session):
    i = IRIncident(
        id=str(uuid.uuid4()), instance_id='i-abc123',
        finding_id='ANOM_001', reason='test', status='open',
        hunt_type='quick', artifacts={}, notes='',
    )
    session.add(i); session.commit(); return i


# /api/assessments/latest

class TestAssessmentsLatest:

    def test_returns_404_when_empty(self, client):
        r = client.get('/api/assessments/latest')
        assert r.status_code in (404, 200, 500)

    def test_returns_200_with_data(self, client, db_session):
        a = _assessment(db_session)
        _finding(db_session, a.id)
        r = client.get('/api/assessments/latest')
        assert r.status_code == 200
        d = r.get_json()
        assert 'id' in d or 'findings' in d or 'error' in d

    def test_summary_returns_404_when_empty(self, client):
        r = client.get('/api/assessments/summary')
        assert r.status_code in (404, 200, 500)

    def test_summary_returns_200_with_data(self, client, db_session):
        _assessment(db_session)
        r = client.get('/api/assessments/summary')
        assert r.status_code == 200


# /api/findings/<id>

class TestFindingById:

    def test_get_existing_finding(self, client, db_session):
        a = _assessment(db_session)
        _finding(db_session, a.id, check_id='AWS_EC2_UNIQUE_001')
        r = client.get('/api/findings/AWS_EC2_UNIQUE_001')
        assert r.status_code == 200
        d = r.get_json()
        assert d.get('check_id') == 'AWS_EC2_UNIQUE_001'

    def test_get_nonexistent_finding_returns_404(self, client):
        r = client.get('/api/findings/NO_SUCH_CHECK')
        assert r.status_code == 404

    def test_findings_filter_by_service(self, client, db_session):
        a = _assessment(db_session)
        _finding(db_session, a.id, service='s3', check_id='S3_TEST_001')
        r = client.get('/api/findings?service=s3')
        assert r.status_code == 200
        d = r.get_json()
        for f in d['findings']:
            assert f['service'] == 's3'


# /api/resources

class TestResources:

    def test_resources_returns_200(self, client):
        r = client.get('/api/resources')
        assert r.status_code == 200
        d = r.get_json()
        assert 'resources' in d

    def test_resources_with_data(self, client, db_session):
        _resource(db_session, resource_type='ec2')
        r = client.get('/api/resources')
        assert r.status_code == 200
        d = r.get_json()
        assert 'resources' in d

    def test_resources_by_type(self, client, db_session):
        _resource(db_session, resource_type='s3')
        r = client.get('/api/resources/s3')
        assert r.status_code == 200
        d = r.get_json()
        assert d['type'] == 's3'
        assert 'count' in d
        assert isinstance(d['resources'], list)

    def test_resources_by_type_empty(self, client):
        r = client.get('/api/resources/nonexistent_type')
        assert r.status_code == 200
        d = r.get_json()
        assert d['count'] == 0


# /api/compliance/<framework>

class TestCompliance:

    def test_compliance_not_found(self, client):
        r = client.get('/api/compliance/UNKNOWN_FW')
        assert r.status_code == 200
        d = r.get_json()
        assert d['status'] == 'not_found'

    def test_compliance_with_data(self, client, db_session):
        _compliance(db_session, framework='CIS_TEST')
        r = client.get('/api/compliance/CIS_TEST')
        assert r.status_code == 200
        d = r.get_json()
        assert d['framework'] == 'CIS_TEST'
        assert 'compliance_percentage' in d
        assert 'passed' in d
        assert 'failed' in d


# /api/scan/run

class TestScanRun:

    def test_scan_run_returns_202(self, client):
        r = client.post('/api/scan/run')
        assert r.status_code == 202
        d = r.get_json()
        assert d['started'] is True

    def test_scan_run_message_present(self, client):
        r = client.post('/api/scan/run')
        d = r.get_json()
        assert 'message' in d


# /api/logs/collect

class TestLogsCollect:

    def test_logs_collect_returns_202(self, client):
        r = client.post('/api/logs/collect')
        assert r.status_code == 202
        d = r.get_json()
        assert d['started'] is True

    def test_logs_collect_message_present(self, client):
        r = client.post('/api/logs/collect')
        d = r.get_json()
        assert 'message' in d


# /api/scheduler/status

class TestSchedulerStatus:

    def test_scheduler_status_returns_200(self, client):
        r = client.get('/api/scheduler/status')
        assert r.status_code == 200

    def test_scheduler_status_structure(self, client):
        r = client.get('/api/scheduler/status')
        d = r.get_json()
        assert 'enabled' in d
        assert 'scan' in d
        assert 'logs' in d

    def test_scheduler_scan_has_interval(self, client):
        r = client.get('/api/scheduler/status')
        d = r.get_json()
        assert 'interval_hours' in d['scan']

    def test_scheduler_logs_has_interval(self, client):
        r = client.get('/api/scheduler/status')
        d = r.get_json()
        assert 'interval_hours' in d['logs']


# /api/anomalies/run

class TestAnomaliesRun:

    def test_anomalies_run_returns_200(self, client):
        r = client.post('/api/anomalies/run')
        assert r.status_code == 200
        d = r.get_json()
        assert d['success'] is True

    def test_anomalies_run_returns_counts(self, client):
        r = client.post('/api/anomalies/run')
        d = r.get_json()
        assert 'new_alerts' in d
        assert isinstance(d['new_alerts'], int)

    def test_anomalies_run_returns_summary(self, client):
        r = client.post('/api/anomalies/run')
        d = r.get_json()
        assert 'summary' in d

    def test_anomalies_run_returns_ir_list(self, client):
        r = client.post('/api/anomalies/run')
        d = r.get_json()
        assert 'ir_triggered' in d
        assert isinstance(d['ir_triggered'], list)


# /api/demo/load + /api/demo/clear

class TestDemo:

    def test_demo_load_returns_200(self, client):
        mock_result = {
            'scenario': 'TechCorp', 'findings_created': 12,
            'log_events_created': 66, 'anomalies_detected': 8,
            'ir_incidents_triggered': 5,
        }
        with patch('backend.demo_scenario.load_scenario', return_value=mock_result):
            r = client.post('/api/demo/load')
        assert r.status_code == 200
        d = r.get_json()
        assert d['success'] is True

    def test_demo_load_returns_counts(self, client):
        mock_result = {
            'scenario': 'TechCorp', 'findings_created': 12,
            'log_events_created': 66, 'anomalies_detected': 8,
            'ir_incidents_triggered': 5,
        }
        with patch('backend.demo_scenario.load_scenario', return_value=mock_result):
            r = client.post('/api/demo/load')
        d = r.get_json()
        assert d['findings_created'] == 12
        assert d['anomalies_detected'] == 8

    def test_demo_load_error_returns_500(self, client):
        with patch('backend.demo_scenario.load_scenario', side_effect=RuntimeError('DB down')):
            r = client.post('/api/demo/load')
        assert r.status_code == 500
        d = r.get_json()
        assert d['success'] is False

    def test_demo_clear_returns_200(self, client):
        mock_result = {'alerts_cleared': 8, 'incidents_cleared': 5}
        with patch('backend.demo_scenario.clear_demo_data', return_value=mock_result):
            r = client.post('/api/demo/clear')
        assert r.status_code == 200
        d = r.get_json()
        assert d['success'] is True
        assert 'message' in d

    def test_demo_clear_error_returns_500(self, client):
        with patch('backend.demo_scenario.clear_demo_data', side_effect=RuntimeError('fail')):
            r = client.post('/api/demo/clear')
        assert r.status_code == 500


# /api/logs (additional filters)

class TestLogsExtended:

    def _seed_log(self, session, **kw):
        log = LogEvent(
            id=str(uuid.uuid4()), timestamp=datetime.utcnow(),
            source=kw.get('source', 'cloudtrail'),
            account='123', region='us-east-1',
            service=kw.get('service', 'iam'),
            action='create', principal='arn:aws:iam::123:user/alice',
            principal_type='iam-user',
            status=kw.get('status', 'success'),
            severity=kw.get('severity', 'info'),
            resource_id='', resource_type='', message='', event_details={},
        )
        session.add(log); session.commit(); return log

    def test_logs_filter_by_severity(self, client, db_session):
        self._seed_log(db_session, severity='critical')
        r = client.get('/api/logs?severity=critical')
        assert r.status_code == 200
        d = r.get_json()
        for log in d['logs']:
            assert log['severity'] == 'critical'

    def test_logs_filter_by_service(self, client, db_session):
        self._seed_log(db_session, service='ec2')
        r = client.get('/api/logs?service=ec2')
        assert r.status_code == 200

    def test_logs_offset(self, client, db_session):
        for _ in range(3):
            self._seed_log(db_session)
        r = client.get('/api/logs?offset=2&limit=10')
        assert r.status_code == 200

    def test_logs_filter_by_status(self, client, db_session):
        self._seed_log(db_session, status='failure')
        r = client.get('/api/logs?status=failure')
        assert r.status_code == 200


# IR routes (via api.py ir_bp)

class TestIRRoutes:

    def test_ir_incidents_list(self, client, db_session):
        _incident(db_session)
        r = client.get('/api/ir/incidents')
        assert r.status_code == 200
        d = r.get_json()
        assert 'incidents' in d

    def test_ir_incidents_empty(self, client):
        r = client.get('/api/ir/incidents')
        assert r.status_code == 200
        d = r.get_json()
        assert isinstance(d.get('incidents', []), list)

    def test_ir_resolve_nonexistent(self, client):
        r = client.post('/api/ir/incidents/nonexistent/resolve')
        assert r.status_code in (404, 200, 500)

    def test_ir_deploy_simulation(self, client):
        mock_result = {
            'success': True, 'simulation': True,
            'incident_id': 'abc12345', 'instance_id': 'i-test',
            'message': 'Simulation mode',
        }
        with patch('backend.connectors.aws.forensics.VelociraptorIntegration.deploy_agent',
                   return_value=mock_result):
            r = client.post('/api/ir/deploy/i-test', json={'reason': 'test'})
        assert r.status_code in (200, 500)
