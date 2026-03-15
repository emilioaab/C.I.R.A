"""
Tests for the Anomaly Detection Engine.
Uses an in-memory SQLite DB — no PostgreSQL or AWS credentials required.
"""

import pytest
import uuid
from datetime import datetime, timedelta
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.api.models import Base, LogEvent, AnomalyAlert
from backend.connectors.aws.anomaly import AnomalyDetector


# ── DB Setup ──────────────────────────────────────────────────────────────────

@pytest.fixture
def session():
    """In-memory SQLite session shared per test."""
    engine = create_engine('sqlite:///:memory:', connect_args={'check_same_thread': False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    s = Session()
    yield s
    s.close()


@pytest.fixture
def detector(session):
    return AnomalyDetector(session=session)


# ── Helpers ───────────────────────────────────────────────────────────────────

def add_log(session, **kwargs):
    defaults = dict(
        id=str(uuid.uuid4()),
        timestamp=datetime.utcnow(),
        source='cloudtrail',
        account='123456789012',
        region='us-east-1',
        service='iam',
        action='create',
        principal='arn:aws:iam::123456789012:user/alice',
        principal_type='iam-user',
        status='success',
        severity='info',
        resource_id='',
        resource_type='',
        message='',
        event_details={},
    )
    defaults.update(kwargs)
    log = LogEvent(**defaults)
    session.add(log)
    session.flush()
    return log


# ── ANOM_001: Root account activity ───────────────────────────────────────────

class TestRootUsage:

    def test_root_triggers_alert(self, session, detector):
        add_log(session, principal='arn:aws:iam::123456789012:root', service='iam', action='create')
        count = detector._rule_root_usage()
        assert count == 1
        alerts = session.query(AnomalyAlert).filter_by(rule_id='ANOM_001').all()
        assert len(alerts) == 1
        assert alerts[0].severity == 'critical'

    def test_normal_user_no_alert(self, session, detector):
        add_log(session, principal='arn:aws:iam::123456789012:user/alice')
        count = detector._rule_root_usage()
        assert count == 0

    def test_deduplication_prevents_second_alert(self, session, detector):
        add_log(session, principal='root-user')
        add_log(session, principal='root-user')
        detector._rule_root_usage()
        session.commit()
        # Run again — should not create a second alert
        count = detector._rule_root_usage()
        assert count == 0


# ── ANOM_002: Brute force login ────────────────────────────────────────────────

class TestFailedLogins:

    def test_three_failures_triggers_alert(self, session, detector):
        for _ in range(3):
            add_log(session, action='login', status='failure',
                    principal='arn:aws:iam::123:user/bob')
        count = detector._rule_failed_logins()
        assert count == 1

    def test_two_failures_no_alert(self, session, detector):
        for _ in range(2):
            add_log(session, action='login', status='failure',
                    principal='arn:aws:iam::123:user/charlie')
        count = detector._rule_failed_logins()
        assert count == 0

    def test_success_logins_not_counted(self, session, detector):
        for _ in range(5):
            add_log(session, action='login', status='success',
                    principal='arn:aws:iam::123:user/dave')
        count = detector._rule_failed_logins()
        assert count == 0

    def test_old_failures_not_counted(self, session, detector):
        old_time = datetime.utcnow() - timedelta(hours=2)
        for _ in range(5):
            add_log(session, action='login', status='failure',
                    timestamp=old_time, principal='arn:aws:iam::123:user/eve')
        count = detector._rule_failed_logins()
        assert count == 0


# ── ANOM_003: CloudTrail disabled ─────────────────────────────────────────────

class TestCloudTrailDisabled:

    def test_stopLogging_triggers_alert(self, session, detector):
        add_log(session, service='cloudtrail', action='modify',
                message='StopLogging called',
                principal='arn:aws:iam::123:user/attacker')
        count = detector._rule_cloudtrail_disabled()
        assert count == 1
        alert = session.query(AnomalyAlert).filter_by(rule_id='ANOM_003').first()
        assert alert.severity == 'critical'

    def test_deleteTrail_triggers_alert(self, session, detector):
        add_log(session, service='cloudtrail', action='delete',
                message='DeleteTrail',
                principal='arn:aws:iam::123:user/admin')
        count = detector._rule_cloudtrail_disabled()
        assert count == 1

    def test_cloudtrail_other_action_no_alert(self, session, detector):
        add_log(session, service='cloudtrail', action='create',
                message='CreateTrail', principal='arn:aws:iam::123:user/admin')
        count = detector._rule_cloudtrail_disabled()
        assert count == 0


# ── ANOM_004: Admin IAM policy attached ───────────────────────────────────────

class TestAdminPolicyAttach:

    def test_admin_keyword_triggers_alert(self, session, detector):
        add_log(session, service='iam', action='attach', status='success',
                message='AttachUserPolicy: AdministratorAccess',
                principal='arn:aws:iam::123:user/mgr')
        count = detector._rule_iam_admin_attach()
        assert count == 1

    def test_non_admin_policy_no_alert(self, session, detector):
        add_log(session, service='iam', action='attach', status='success',
                message='AttachUserPolicy: ReadOnlyAccess',
                principal='arn:aws:iam::123:user/mgr')
        count = detector._rule_iam_admin_attach()
        assert count == 0

    def test_failed_attach_no_alert(self, session, detector):
        add_log(session, service='iam', action='attach', status='failure',
                message='AttachUserPolicy: AdministratorAccess',
                principal='arn:aws:iam::123:user/mgr')
        count = detector._rule_iam_admin_attach()
        assert count == 0


# ── ANOM_005: Access denied spike ─────────────────────────────────────────────

class TestAccessDeniedSpike:

    def test_five_denials_triggers_alert(self, session, detector):
        for _ in range(5):
            add_log(session, action='access_denied',
                    principal='arn:aws:iam::123:user/frank')
        count = detector._rule_access_denied_spike()
        assert count == 1

    def test_four_denials_no_alert(self, session, detector):
        for _ in range(4):
            add_log(session, action='access_denied',
                    principal='arn:aws:iam::123:user/grace')
        count = detector._rule_access_denied_spike()
        assert count == 0


# ── ANOM_006: Security group opened to internet ───────────────────────────────

class TestSGOpened:

    def test_cidr_0000_triggers_alert(self, session, detector):
        add_log(session, action='sg_modify', status='success',
                message='AuthorizeSecurityGroupIngress 0.0.0.0/0',
                principal='arn:aws:iam::123:user/ops',
                resource_id='sg-abc123')
        count = detector._rule_sg_opened()
        assert count == 1
        alert = session.query(AnomalyAlert).filter_by(rule_id='ANOM_006').first()
        assert alert.severity == 'high'

    def test_restricted_cidr_no_alert(self, session, detector):
        add_log(session, action='sg_modify', status='success',
                message='AuthorizeSecurityGroupIngress 10.0.0.0/16',
                principal='arn:aws:iam::123:user/ops')
        count = detector._rule_sg_opened()
        assert count == 0

    def test_failed_sg_modify_no_alert(self, session, detector):
        add_log(session, action='sg_modify', status='failure',
                message='0.0.0.0/0', principal='arn:aws:iam::123:user/ops')
        count = detector._rule_sg_opened()
        assert count == 0


# ── ANOM_007: API call spike ──────────────────────────────────────────────────

class TestAPISpike:

    def test_fifty_calls_triggers_alert(self, session, detector):
        for _ in range(50):
            add_log(session, principal='arn:aws:iam::123:user/scanner')
        count = detector._rule_api_call_spike()
        assert count == 1

    def test_49_calls_no_alert(self, session, detector):
        for _ in range(49):
            add_log(session, principal='arn:aws:iam::123:user/normal')
        count = detector._rule_api_call_spike()
        assert count == 0


# ── ANOM_008: IAM created off-hours ───────────────────────────────────────────

class TestOffHoursIAM:

    def test_creation_at_3am_triggers_alert(self, session, detector):
        night = datetime.utcnow().replace(hour=3, minute=0)
        add_log(session, service='iam', action='create', status='success',
                timestamp=night, principal='arn:aws:iam::123:user/night-owl')
        count = detector._rule_iam_created_off_hours()
        assert count == 1

    def test_creation_at_noon_no_alert(self, session, detector):
        noon = datetime.utcnow().replace(hour=12, minute=0)
        add_log(session, service='iam', action='create', status='success',
                timestamp=noon, principal='arn:aws:iam::123:user/day-worker')
        count = detector._rule_iam_created_off_hours()
        assert count == 0

    def test_creation_at_21_triggers_alert(self, session, detector):
        late = datetime.utcnow().replace(hour=21, minute=0)
        add_log(session, service='iam', action='create', status='success',
                timestamp=late, principal='arn:aws:iam::123:user/late-op')
        count = detector._rule_iam_created_off_hours()
        assert count == 1


# ── run_all orchestrator ──────────────────────────────────────────────────────

class TestRunAll:

    def test_run_all_returns_total_count(self, session, detector):
        # ANOM_001: root usage
        add_log(session, principal='arn:aws:iam::123:root')
        # ANOM_003: cloudtrail disabled
        add_log(session, service='cloudtrail', action='delete',
                message='DeleteTrail', principal='arn:aws:iam::123:user/bad')
        total = detector.run_all()
        assert total >= 2

    def test_run_all_commits_to_db(self, session, detector):
        add_log(session, principal='arn:aws:iam::123:root')
        detector.run_all()
        alerts = session.query(AnomalyAlert).all()
        assert len(alerts) > 0

    def test_get_summary_after_run(self, session, detector):
        add_log(session, principal='arn:aws:iam::123:root')
        detector.run_all()
        summary = detector.get_summary()
        assert 'total_open' in summary
        assert summary['total_open'] >= 1
        assert summary['critical'] >= 1
