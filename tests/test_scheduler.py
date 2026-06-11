"""
Tests for the background scheduler module.
No actual threads are started - we test state management and the public API.
"""

import os
from unittest.mock import patch


class TestGetState:

    def test_get_state_returns_dict(self):
        from backend.scheduler import get_state
        state = get_state()
        assert isinstance(state, dict)

    def test_get_state_has_enabled_key(self):
        from backend.scheduler import get_state
        state = get_state()
        assert 'enabled' in state

    def test_get_state_has_scan_section(self):
        from backend.scheduler import get_state
        state = get_state()
        assert 'scan' in state
        assert 'interval_hours' in state['scan']

    def test_get_state_has_logs_section(self):
        from backend.scheduler import get_state
        state = get_state()
        assert 'logs' in state
        assert 'interval_hours' in state['logs']

    def test_get_state_returns_copy(self):
        from backend.scheduler import get_state
        s1 = get_state()
        s2 = get_state()
        s1['enabled'] = not s1['enabled']
        assert s1['enabled'] != s2['enabled']  # mutation didn't affect original

    def test_scan_interval_default(self):
        from backend.scheduler import get_state
        state = get_state()
        assert state['scan']['interval_hours'] >= 1

    def test_logs_interval_default(self):
        from backend.scheduler import get_state
        state = get_state()
        assert state['logs']['interval_hours'] >= 1

    def test_last_run_initially_none(self):
        import backend.scheduler as sched
        # Reset state for this test
        original = sched._state['scan']['last_run']
        sched._state['scan']['last_run'] = None
        state = sched.get_state()
        assert state['scan']['last_run'] is None
        sched._state['scan']['last_run'] = original


class TestStartDisabled:

    def test_start_when_disabled_does_nothing(self):
        from backend import scheduler
        with patch.dict(os.environ, {'SCHEDULER_ENABLED': 'false'}):
            # Reset enabled state
            scheduler._state['enabled'] = False
            scheduler.start()
            assert scheduler._state['enabled'] is False

    def test_start_idempotent(self):
        from backend import scheduler
        with patch.dict(os.environ, {'SCHEDULER_ENABLED': 'true'}):
            scheduler._state['enabled'] = True  # already running
            original_enabled = scheduler._state['enabled']
            scheduler.start()  # should no-op
            assert scheduler._state['enabled'] == original_enabled


class TestJobImplementations:

    def test_run_scan_catches_exception(self):
        from backend.scheduler import _run_scan
        with patch('backend.scheduler._run_scan', wraps=_run_scan):
            with patch('aws_cspm_scanner.AWSCSPMScanner') as mock_scanner:
                mock_scanner.return_value.scan_environment.side_effect = Exception('AWS error')
                result = _run_scan()
                assert result is False

    def test_run_logs_catches_exception(self):
        from backend.scheduler import _run_logs_and_detection
        with patch('backend.connectors.aws.logs.LogCollector') as mock_collector:
            mock_collector.side_effect = Exception('connection refused')
            result = _run_logs_and_detection()
            assert result is False

    def test_run_scan_success_path(self):
        from backend.scheduler import _run_scan
        with patch('aws_cspm_scanner.AWSCSPMScanner') as mock_scanner:
            mock_scanner.return_value.scan_environment.return_value = None
            result = _run_scan()
            assert result is True
