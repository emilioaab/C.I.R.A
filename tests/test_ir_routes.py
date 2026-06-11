"""
Tests for the IR Flask blueprint at backend/api/routes.py:
deploy_agent, run_hunt, get_results, list_incidents, resolve_incident, ir_status.

VelociraptorIntegration is mocked so no real agent is needed.
"""

import os
import pytest
from unittest.mock import patch, MagicMock

os.environ.setdefault('DB_USER',     'test')
os.environ.setdefault('DB_PASSWORD', 'test')
os.environ.setdefault('DB_HOST',     'localhost')
os.environ.setdefault('DB_PORT',     '5432')
os.environ.setdefault('DB_NAME',     'cira_test')
os.environ['CIRA_API_KEY'] = ''


@pytest.fixture
def client():
    import api as app_module
    app_module.app.config['TESTING'] = True
    with app_module.app.test_client() as c:
        yield c


# ============================================================================
# /api/ir/status
# ============================================================================

class TestIRStatus:

    def test_status_returns_200(self, client):
        with patch('backend.api.routes.VelociraptorIntegration') as Velo:
            v = MagicMock()
            v.is_connected.return_value = False
            v.api_config = '/path/to/config.yaml'
            Velo.return_value = v
            r = client.get('/api/ir/status')
        assert r.status_code == 200
        d = r.get_json()
        assert 'velociraptor_connected' in d
        assert d['velociraptor_connected'] is False

    def test_status_connected_true(self, client):
        with patch('backend.api.routes.VelociraptorIntegration') as Velo:
            v = MagicMock()
            v.is_connected.return_value = True
            v.api_config = '/path/to/config.yaml'
            Velo.return_value = v
            r = client.get('/api/ir/status')
        d = r.get_json()
        assert d['velociraptor_connected'] is True
        assert d['note'] == ''

    def test_status_connected_false_has_note(self, client):
        with patch('backend.api.routes.VelociraptorIntegration') as Velo:
            v = MagicMock()
            v.is_connected.return_value = False
            v.api_config = '/p'
            Velo.return_value = v
            r = client.get('/api/ir/status')
        d = r.get_json()
        assert d['note']


# ============================================================================
# /api/ir/deploy/<id>
# ============================================================================

class TestIRDeploy:

    def test_deploy_success(self, client):
        with patch('backend.api.routes.VelociraptorIntegration') as Velo:
            v = MagicMock()
            v.deploy_agent.return_value = {
                'success': True, 'incident_id': 'abc',
                'simulation': True, 'mode': 'simulation',
                'instance_id': 'i-x', 'message': 'ok',
            }
            Velo.return_value = v
            r = client.post('/api/ir/deploy/i-x', json={'finding_id': 'F1', 'reason': 'r'})
        assert r.status_code == 200
        d = r.get_json()
        assert d['success'] is True

    def test_deploy_failure_returns_500(self, client):
        with patch('backend.api.routes.VelociraptorIntegration') as Velo:
            v = MagicMock()
            v.deploy_agent.return_value = {'success': False, 'message': 'no'}
            Velo.return_value = v
            r = client.post('/api/ir/deploy/i-x')
        assert r.status_code == 500

    def test_deploy_with_no_body(self, client):
        with patch('backend.api.routes.VelociraptorIntegration') as Velo:
            v = MagicMock()
            v.deploy_agent.return_value = {'success': True}
            Velo.return_value = v
            r = client.post('/api/ir/deploy/i-x')
        assert r.status_code == 200
        v.deploy_agent.assert_called_once()


# ============================================================================
# /api/ir/hunt/<id>
# ============================================================================

class TestIRHunt:

    def test_hunt_success(self, client):
        with patch('backend.api.routes.VelociraptorIntegration') as Velo:
            v = MagicMock()
            v.run_hunt.return_value = {
                'success': True, 'results': {}, 'hunt_type': 'quick',
            }
            Velo.return_value = v
            r = client.post('/api/ir/hunt/i-x', json={'hunt_type': 'full'})
        assert r.status_code == 200
        v.run_hunt.assert_called_with('i-x', hunt_type='full')

    def test_hunt_default_quick(self, client):
        with patch('backend.api.routes.VelociraptorIntegration') as Velo:
            v = MagicMock()
            v.run_hunt.return_value = {'success': True}
            Velo.return_value = v
            r = client.post('/api/ir/hunt/i-x')
        v.run_hunt.assert_called_with('i-x', hunt_type='quick')

    def test_hunt_failure_returns_500(self, client):
        with patch('backend.api.routes.VelociraptorIntegration') as Velo:
            v = MagicMock()
            v.run_hunt.return_value = {'success': False}
            Velo.return_value = v
            r = client.post('/api/ir/hunt/i-x')
        assert r.status_code == 500


# ============================================================================
# /api/ir/results/<id>
# ============================================================================

class TestIRResults:

    def test_results_returns_200(self, client):
        with patch('backend.api.routes.VelociraptorIntegration') as Velo:
            v = MagicMock()
            v.get_artifacts.return_value = {'instance_id': 'i-x', 'found': True}
            Velo.return_value = v
            r = client.get('/api/ir/results/i-x')
        assert r.status_code == 200
        d = r.get_json()
        assert d['found'] is True


# ============================================================================
# /api/ir/incidents/<id>/resolve
# ============================================================================

class TestIRResolve:

    def test_resolve_success(self, client):
        with patch('backend.api.routes.VelociraptorIntegration') as Velo:
            v = MagicMock()
            v.resolve_incident.return_value = {
                'success': True, 'incident_id': 'inc-1', 'status': 'resolved',
            }
            Velo.return_value = v
            r = client.post('/api/ir/incidents/inc-1/resolve', json={'notes': 'fixed'})
        assert r.status_code == 200
        v.resolve_incident.assert_called_with('inc-1', notes='fixed')

    def test_resolve_not_found_returns_404(self, client):
        with patch('backend.api.routes.VelociraptorIntegration') as Velo:
            v = MagicMock()
            v.resolve_incident.return_value = {
                'success': False, 'error': 'not found',
            }
            Velo.return_value = v
            r = client.post('/api/ir/incidents/inc-x/resolve')
        assert r.status_code == 404


# ============================================================================
# /api/ir/incidents (with filter)
# ============================================================================

class TestIRIncidents:

    def test_list_default_all(self, client):
        with patch('backend.api.routes.VelociraptorIntegration') as Velo:
            v = MagicMock()
            v.list_incidents.return_value = [{'incident_id': 'a'}]
            Velo.return_value = v
            r = client.get('/api/ir/incidents')
        assert r.status_code == 200
        d = r.get_json()
        assert d['total'] == 1
        v.list_incidents.assert_called_with(status_filter='all')

    def test_list_filtered(self, client):
        with patch('backend.api.routes.VelociraptorIntegration') as Velo:
            v = MagicMock()
            v.list_incidents.return_value = []
            Velo.return_value = v
            r = client.get('/api/ir/incidents?status=open')
        v.list_incidents.assert_called_with(status_filter='open')
