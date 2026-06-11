"""
Tests for VelociraptorIntegration - covers simulation mode paths only.
No Velociraptor server or real AWS needed.
"""

import pytest
import os
from unittest.mock import patch, MagicMock
from datetime import datetime

os.environ.setdefault('VELOCIRAPTOR_URL', '')   # force simulation mode
os.environ.setdefault('AWS_REGION', 'us-east-1')

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from backend.api.models import Base, IRIncident as IRIncidentDB


@pytest.fixture
def db_session():
    engine = create_engine('sqlite:///:memory:', connect_args={'check_same_thread': False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    s = Session()
    yield s
    s.close()


@pytest.fixture
def velo():
    """VelociraptorIntegration with boto3 mocked out."""
    with patch('boto3.client', return_value=MagicMock()):
        from backend.connectors.aws.forensics import VelociraptorIntegration
        return VelociraptorIntegration()


# IRIncident / IRStatus dataclasses

class TestIRDataclasses:

    def test_irincident_defaults(self):
        from backend.connectors.aws.forensics import IRIncident, IRStatus, HuntType
        now = datetime.utcnow().isoformat()
        inc = IRIncident(
            incident_id='abc123',
            instance_id='i-abc',
            finding_id='ANOM_001',
            reason='test reason',
            status=IRStatus.OPEN,
            created_at=now,
            updated_at=now,
        )
        assert inc.status == IRStatus.OPEN
        assert inc.hunt_type == HuntType.QUICK
        assert inc.artifacts is None or inc.artifacts == {}

    def test_irincident_to_dict(self):
        from backend.connectors.aws.forensics import IRIncident, IRStatus
        now = datetime.utcnow().isoformat()
        inc = IRIncident(
            incident_id='abc', instance_id='i-1',
            finding_id='', reason='',
            status=IRStatus.OPEN, created_at=now, updated_at=now,
        )
        d = inc.to_dict()
        assert d['incident_id'] == 'abc'
        assert d['status'] == IRStatus.OPEN.value

    def test_irstatus_values(self):
        from backend.connectors.aws.forensics import IRStatus
        assert IRStatus.OPEN.value == 'open'
        assert IRStatus.INVESTIGATING.value == 'investigating'
        assert IRStatus.RESOLVED.value == 'resolved'

    def test_hunttype_values(self):
        from backend.connectors.aws.forensics import HuntType
        assert HuntType.QUICK.value == 'quick'
        assert HuntType.FULL.value == 'full'
        assert HuntType.PROCESSES.value == 'processes'
        assert HuntType.NETWORK.value == 'network'


# is_connected

class TestIsConnected:

    def test_no_url_returns_false(self, velo):
        velo.server_url = ''
        assert velo.is_connected() is False

    def test_url_set_but_unreachable(self, velo):
        velo.server_url = 'https://127.0.0.1:19999'
        # Port 19999 should be closed - should return False, not raise
        result = velo.is_connected()
        assert isinstance(result, bool)


# deploy_agent

class TestDeployAgent:

    def test_simulation_when_no_url(self, velo):
        # Force simulation: no Velociraptor binary AND SSM rejects the instance.
        velo.api_config = '/tmp/cira-does-not-exist.yaml'
        velo.binary = '/tmp/cira-does-not-exist'
        velo._ssm.send_command.side_effect = Exception('SSM unavailable')
        result = velo.deploy_agent('i-abc123', finding_id='ANOM_001', reason='test')
        assert result['success'] is True
        assert result['simulation'] is True
        assert 'incident_id' in result
        assert result['instance_id'] == 'i-abc123'

    def test_returns_incident_id(self, velo):
        velo.server_url = ''
        result = velo.deploy_agent('i-test999')
        assert len(result['incident_id']) > 0

    def test_message_present(self, velo):
        velo.server_url = ''
        result = velo.deploy_agent('i-test999')
        assert 'message' in result

    def test_next_step_present(self, velo):
        velo.server_url = ''
        result = velo.deploy_agent('i-test999')
        assert 'next_step' in result

    def test_ssm_failure_falls_back_to_simulation(self, velo):
        velo.server_url = 'https://127.0.0.1:8889'
        velo._ssm.send_command.side_effect = Exception('SSM unavailable')
        with patch.object(velo, 'is_connected', return_value=True):
            result = velo.deploy_agent('i-test888')
        assert result['success'] is True
        assert result['simulation'] is True


# run_hunt

class TestRunHunt:

    def test_simulation_returns_results(self, velo):
        velo.server_url = ''
        velo.deploy_agent('i-hunt-test')
        result = velo.run_hunt('i-hunt-test', hunt_type='quick')
        assert result['success'] is True
        assert result['simulation'] is True
        assert 'results' in result

    def test_run_hunt_all_types(self, velo):
        for hunt_type in ('quick', 'full', 'processes', 'network'):
            velo.server_url = ''
            velo.deploy_agent(f'i-type-{hunt_type}')
            result = velo.run_hunt(f'i-type-{hunt_type}', hunt_type=hunt_type)
            assert result['success'] is True
            assert result['hunt_type'] == hunt_type

    def test_invalid_hunt_type_falls_back_to_quick(self, velo):
        velo.server_url = ''
        velo.deploy_agent('i-bad-type')
        result = velo.run_hunt('i-bad-type', hunt_type='invalid_type')
        assert result['success'] is True

    def test_artifacts_collected_list_present(self, velo):
        velo.server_url = ''
        velo.deploy_agent('i-artifacts-test')
        result = velo.run_hunt('i-artifacts-test', hunt_type='quick')
        assert 'artifacts_collected' in result
        assert isinstance(result['artifacts_collected'], list)


# _simulate_hunt_results

class TestSimulateHuntResults:

    def test_demo_instance_returns_attack_artifacts(self, velo):
        from backend.connectors.aws.forensics import HuntType
        result = velo._simulate_hunt_results('i-0abcdef123456789a', HuntType.QUICK)
        assert result['simulation'] is True
        assert len(result['suspicious_indicators']) > 3
        # Should contain crypto miner evidence
        indicators = ' '.join(result['suspicious_indicators'])
        assert 'xmrig' in indicators or 'miner' in indicators.lower() or 'reverse shell' in indicators.lower()

    def test_demo_instance_has_malicious_process(self, velo):
        from backend.connectors.aws.forensics import HuntType
        result = velo._simulate_hunt_results('i-0abcdef123456789a', HuntType.FULL)
        process_names = [p['name'] for p in result['processes']]
        assert 'xmrig' in process_names

    def test_generic_instance_returns_basic_artifacts(self, velo):
        from backend.connectors.aws.forensics import HuntType
        result = velo._simulate_hunt_results('i-generic-instance', HuntType.QUICK)
        assert result['simulation'] is True
        assert 'processes' in result
        assert 'network_connections' in result
        assert 'recent_logins' in result
        assert 'suspicious_indicators' in result

    def test_generic_instance_has_fewer_indicators(self, velo):
        from backend.connectors.aws.forensics import HuntType
        generic = velo._simulate_hunt_results('i-generic-instance', HuntType.QUICK)
        demo    = velo._simulate_hunt_results('i-0abcdef123456789a', HuntType.QUICK)
        assert len(demo['suspicious_indicators']) > len(generic['suspicious_indicators'])


# get_artifacts

class TestGetArtifacts:

    def test_no_incident_returns_not_found(self, velo):
        result = velo.get_artifacts('i-no-incident')
        assert result['found'] is False
        assert 'message' in result

    def test_after_deploy_returns_incident(self, velo):
        velo.server_url = ''
        velo.deploy_agent('i-art-test')
        result = velo.get_artifacts('i-art-test')
        assert 'incident_id' in result
        assert result['instance_id'] == 'i-art-test'

    def test_artifacts_present_after_hunt(self, velo):
        velo.server_url = ''
        velo.deploy_agent('i-art-hunt')
        velo.run_hunt('i-art-hunt', hunt_type='quick')
        result = velo.get_artifacts('i-art-hunt')
        assert 'incident_id' in result
        assert 'artifacts' in result


# _incident_to_db_row / _db_row_to_incident

class TestIncidentConversion:

    def test_incident_to_db_row(self):
        from backend.connectors.aws.forensics import (
            IRIncident, IRStatus, HuntType, _incident_to_db_row,
        )
        now = datetime.utcnow().isoformat()
        inc = IRIncident(
            incident_id='test-123', instance_id='i-abc',
            finding_id='ANOM_001', reason='test',
            status=IRStatus.INVESTIGATING, hunt_type=HuntType.FULL,
            created_at=now, updated_at=now,
        )
        row = _incident_to_db_row(inc)
        assert row.id == 'test-123'
        assert row.instance_id == 'i-abc'
        assert row.status == 'investigating'
        assert row.hunt_type == 'full'

    def test_db_row_to_incident(self, db_session):
        from backend.connectors.aws.forensics import _db_row_to_incident, IRStatus
        row = IRIncidentDB(
            id='row-456', instance_id='i-xyz',
            finding_id='ANOM_003', reason='auto',
            status='open', hunt_type='quick',
            artifacts={}, notes='',
        )
        db_session.add(row)
        db_session.commit()

        inc = _db_row_to_incident(row)
        assert inc.incident_id == 'row-456'
        assert inc.instance_id == 'i-xyz'
        assert inc.status == IRStatus.OPEN
