"""
Tests for the demo scenario module.
Uses SQLite in-memory - patches _db_session so no PostgreSQL needed.
"""

import pytest
from unittest.mock import patch
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from backend.api.models import (
    Base, Assessment, Finding, LogEvent,
    AnomalyAlert, ComplianceStatus, Resource,
)


@pytest.fixture
def session():
    engine = create_engine('sqlite:///:memory:', connect_args={'check_same_thread': False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    s = Session()
    yield s
    s.close()


# load_scenario

class TestLoadScenario:

    def test_load_creates_assessment(self, session):
        from backend.demo_scenario import load_scenario
        with patch('backend.demo_scenario._db_session', return_value=session):
            load_scenario()
        # Multi-tenant: one Assessment row per demo company.
        assessments = session.query(Assessment).filter_by(environment='demo').all()
        assert len(assessments) > 0

    def test_load_creates_findings(self, session):
        from backend.demo_scenario import load_scenario
        with patch('backend.demo_scenario._db_session', return_value=session):
            load_scenario()
        # Findings hang off each company's assessment - just check any exist.
        findings = session.query(Finding).all()
        assert len(findings) > 0

    def test_load_creates_log_events(self, session):
        from backend.demo_scenario import load_scenario
        with patch('backend.demo_scenario._db_session', return_value=session):
            load_scenario()
        logs = session.query(LogEvent).all()
        assert len(logs) > 0

    def test_load_creates_compliance_records(self, session):
        from backend.demo_scenario import load_scenario
        with patch('backend.demo_scenario._db_session', return_value=session):
            load_scenario()
        # 4 frameworks (CIS, GDPR, HIPAA, PCI-DSS) per demo company.
        compliance = session.query(ComplianceStatus).all()
        assert len(compliance) > 0
        assert len(compliance) % 4 == 0

    def test_load_creates_anomaly_alerts(self, session):
        from backend.demo_scenario import load_scenario
        with patch('backend.demo_scenario._db_session', return_value=session):
            load_scenario()
        alerts = session.query(AnomalyAlert).all()
        assert len(alerts) >= 1  # at least one rule should fire on demo data

    def test_return_value_structure(self, session):
        from backend.demo_scenario import load_scenario
        with patch('backend.demo_scenario._db_session', return_value=session):
            result = load_scenario()
        assert 'findings_created' in result
        assert 'log_events_created' in result
        assert 'anomalies_detected' in result
        assert 'ir_incidents_triggered' in result
        assert 'scenario' in result

    def test_return_value_counts(self, session):
        from backend.demo_scenario import load_scenario
        with patch('backend.demo_scenario._db_session', return_value=session):
            result = load_scenario()
        # Multi-tenant: counts vary by portfolio - just check shape and sanity.
        assert result['findings_created'] > 0
        assert result['log_events_created'] > 0
        assert isinstance(result['anomalies_detected'], int)
        assert result['anomalies_detected'] >= 0

    def test_demo_resource_created(self, session):
        from backend.demo_scenario import load_scenario
        with patch('backend.demo_scenario._db_session', return_value=session):
            load_scenario()
        # Resources are loaded per company - just check at least one exists.
        resources = session.query(Resource).all()
        assert len(resources) > 0

    def test_load_is_idempotent(self, session):
        from backend.demo_scenario import load_scenario
        with patch('backend.demo_scenario._db_session', return_value=session):
            load_scenario()
            count_first = session.query(Assessment).filter_by(environment='demo').count()
            load_scenario()
            count_second = session.query(Assessment).filter_by(environment='demo').count()
        # Second load should clear + reload - no doubling.
        assert count_second == count_first

    def test_findings_include_critical(self, session):
        from backend.demo_scenario import load_scenario
        with patch('backend.demo_scenario._db_session', return_value=session):
            load_scenario()
        critical = session.query(Finding).filter_by(severity='CRITICAL').all()
        assert len(critical) >= 1

    def test_log_events_cover_all_phases(self, session):
        from backend.demo_scenario import load_scenario, DEMO_ACCOUNT
        with patch('backend.demo_scenario._db_session', return_value=session):
            load_scenario()
        # Phase 1-3: root login failures + success + cloudtrail stop
        failed_logins = session.query(LogEvent).filter_by(
            account=DEMO_ACCOUNT, action='login', status='failure'
        ).all()
        assert len(failed_logins) >= 3


# clear_demo_data

class TestClearDemoData:

    def test_clear_removes_assessment(self, session):
        from backend.demo_scenario import load_scenario, clear_demo_data, DEMO_ASSESSMENT_ID
        with patch('backend.demo_scenario._db_session', return_value=session):
            load_scenario()
        clear_demo_data(session=session)
        assert session.query(Assessment).filter_by(id=DEMO_ASSESSMENT_ID).first() is None

    def test_clear_removes_log_events(self, session):
        from backend.demo_scenario import load_scenario, clear_demo_data, DEMO_ACCOUNT
        with patch('backend.demo_scenario._db_session', return_value=session):
            load_scenario()
        clear_demo_data(session=session)
        remaining = session.query(LogEvent).filter_by(account=DEMO_ACCOUNT).all()
        assert len(remaining) == 0

    def test_clear_removes_open_alerts(self, session):
        from backend.demo_scenario import load_scenario, clear_demo_data
        with patch('backend.demo_scenario._db_session', return_value=session):
            load_scenario()
        clear_demo_data(session=session)
        open_alerts = session.query(AnomalyAlert).filter_by(status='open').all()
        assert len(open_alerts) == 0

    def test_clear_returns_counts(self, session):
        from backend.demo_scenario import load_scenario, clear_demo_data
        with patch('backend.demo_scenario._db_session', return_value=session):
            load_scenario()
        result = clear_demo_data(session=session)
        assert 'alerts_cleared' in result
        assert 'incidents_cleared' in result
        assert result['alerts_cleared'] >= 0
        assert result['incidents_cleared'] >= 0

    def test_clear_on_empty_db_is_safe(self, session):
        from backend.demo_scenario import clear_demo_data
        # No load - clearing empty should not raise
        result = clear_demo_data(session=session)
        assert result['alerts_cleared'] == 0
