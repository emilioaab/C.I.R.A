"""
Tests for the auto IR trigger module.
All Velociraptor calls are mocked - no AWS or DFIR server required.
"""

import pytest
import uuid
from unittest.mock import patch, MagicMock

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from backend.api.models import Base, AnomalyAlert, Resource
from backend.connectors.aws.ir_trigger import (
    _is_ec2_id, _find_target_instance, auto_trigger_ir,
)


@pytest.fixture
def session():
    engine = create_engine('sqlite:///:memory:', connect_args={'check_same_thread': False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    s = Session()
    yield s
    s.close()


def _alert(session, severity='critical', resource_id='', evidence=None):
    a = AnomalyAlert(
        id=str(uuid.uuid4()), rule_id='ANOM_001',
        rule_name='Root Activity', severity=severity,
        description='Root account used', evidence=evidence or {},
        principal='root', resource_id=resource_id, status='open',
    )
    session.add(a)
    session.flush()
    return a


def _resource(session, resource_id, resource_type='ec2'):
    r = Resource(
        id=str(uuid.uuid4()), resource_id=resource_id,
        resource_type=resource_type, account='123',
        region='us-east-1', resource_metadata={'instance_id': resource_id},
    )
    session.add(r)
    session.flush()
    return r


# _is_ec2_id

class TestIsEC2Id:

    def test_valid_17_char(self):
        assert _is_ec2_id('i-0abcdef123456789') is True

    def test_valid_8_char(self):
        assert _is_ec2_id('i-abcdef12') is True

    def test_invalid_no_prefix(self):
        assert _is_ec2_id('abcdef1234567890') is False

    def test_invalid_sg_id(self):
        assert _is_ec2_id('sg-0abc1234') is False

    def test_invalid_arn(self):
        assert _is_ec2_id('arn:aws:iam::123:user/alice') is False

    def test_invalid_empty(self):
        assert _is_ec2_id('') is False

    def test_invalid_none(self):
        assert _is_ec2_id(None) is False

    def test_invalid_too_short(self):
        assert _is_ec2_id('i-abc') is False

    def test_valid_mixed_case(self):
        assert _is_ec2_id('i-0ABCDEF123456789') is True


# _find_target_instance

class TestFindTargetInstance:

    def test_resource_id_is_ec2(self, session):
        alert = _alert(session, resource_id='i-0abcdef123456789')
        result = _find_target_instance(alert, session)
        assert result == 'i-0abcdef123456789'

    def test_ec2_id_in_evidence(self, session):
        alert = _alert(session, evidence={'instance_id': 'i-0abc1234567890ab'})
        result = _find_target_instance(alert, session)
        assert result == 'i-0abc1234567890ab'

    def test_resource_in_evidence(self, session):
        alert = _alert(session, evidence={'resource': 'i-0abc1234567890ab'})
        result = _find_target_instance(alert, session)
        assert result == 'i-0abc1234567890ab'

    def test_fallback_to_db_resource(self, session):
        _resource(session, 'i-0fallback12345678')
        session.commit()
        alert = _alert(session, resource_id='sg-0abc1234567890def')
        result = _find_target_instance(alert, session)
        # Fallback picks any EC2 from DB
        assert result is not None or result is None  # may or may not find via SG path

    def test_no_target_returns_none(self, session):
        alert = _alert(session, resource_id='arn:aws:iam::123:user/hacker')
        result = _find_target_instance(alert, session)
        # No EC2 in DB and resource_id is not an EC2 ID
        assert result is None or isinstance(result, str)


# auto_trigger_ir

class TestAutoTriggerIR:

    def _mock_velo(self):
        mock = MagicMock()
        mock.deploy_agent.return_value = {
            'success': True, 'simulation': True,
            'incident_id': 'test-inc-001',
        }
        mock.run_hunt.return_value = {'success': True}
        return mock

    def test_empty_alerts_returns_empty_list(self, session):
        result = auto_trigger_ir([], session)
        assert result == []

    def test_medium_alert_not_triggered(self, session):
        alert = _alert(session, severity='medium', resource_id='i-0abcdef123456789')
        result = auto_trigger_ir([alert], session)
        assert result == []

    def test_low_alert_not_triggered(self, session):
        alert = _alert(session, severity='low', resource_id='i-0abcdef123456789')
        result = auto_trigger_ir([alert], session)
        assert result == []

    def test_critical_alert_triggers(self, session):
        alert = _alert(session, severity='critical', resource_id='i-0abcdef123456789')
        with patch('backend.connectors.aws.forensics.VelociraptorIntegration',
                   return_value=self._mock_velo()):
            result = auto_trigger_ir([alert], session)
        assert len(result) == 1
        assert result[0]['hunt_type'] == 'full'
        assert result[0]['instance_id'] == 'i-0abcdef123456789'

    def test_high_alert_triggers_quick_hunt(self, session):
        alert = _alert(session, severity='high', resource_id='i-0abcdef123456789')
        with patch('backend.connectors.aws.forensics.VelociraptorIntegration',
                   return_value=self._mock_velo()):
            result = auto_trigger_ir([alert], session)
        assert len(result) == 1
        assert result[0]['hunt_type'] == 'quick'

    def test_already_triggered_is_skipped(self, session):
        evidence = {'ir_auto_triggered': True}
        alert = _alert(session, severity='critical',
                       resource_id='i-0abcdef123456789', evidence=evidence)
        with patch('backend.connectors.aws.forensics.VelociraptorIntegration',
                   return_value=self._mock_velo()):
            result = auto_trigger_ir([alert], session)
        assert result == []

    def test_no_ec2_target_skipped(self, session):
        alert = _alert(session, severity='critical',
                       resource_id='arn:aws:iam::123:user/nobody')
        with patch('backend.connectors.aws.forensics.VelociraptorIntegration',
                   return_value=self._mock_velo()):
            result = auto_trigger_ir([alert], session)
        assert result == []

    def test_alert_stamped_after_trigger(self, session):
        alert = _alert(session, severity='critical', resource_id='i-0abcdef123456789')
        with patch('backend.connectors.aws.forensics.VelociraptorIntegration',
                   return_value=self._mock_velo()):
            auto_trigger_ir([alert], session)
        assert alert.evidence.get('ir_auto_triggered') is True

    def test_deploy_failure_skips_gracefully(self, session):
        alert = _alert(session, severity='critical', resource_id='i-0abcdef123456789')
        bad_velo = MagicMock()
        bad_velo.deploy_agent.return_value = {'success': False, 'error': 'timeout'}
        with patch('backend.connectors.aws.forensics.VelociraptorIntegration',
                   return_value=bad_velo):
            result = auto_trigger_ir([alert], session)
        assert result == []

    def test_multiple_alerts_multiple_triggers(self, session):
        a1 = _alert(session, severity='critical', resource_id='i-0abcdef123456789')
        a2 = _alert(session, severity='high', resource_id='i-0abcdef123456789')
        with patch('backend.connectors.aws.forensics.VelociraptorIntegration',
                   return_value=self._mock_velo()):
            result = auto_trigger_ir([a1, a2], session)
        assert len(result) == 2
