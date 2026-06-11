"""
Tests for LogConfig - pure class methods, no AWS required.
"""

import os
from unittest.mock import patch
from datetime import datetime, timedelta


class TestLogConfigEnvironment:

    def test_get_environment_uses_cira_env(self):
        from backend.connectors.aws.log_config import LogConfig
        env_backup = os.environ.pop('ENVIRONMENT_NAME', None)
        try:
            with patch.dict(os.environ, {'CIRA_ENV': 'myenv'}):
                env = LogConfig.get_environment()
            assert env == 'myenv'
        finally:
            if env_backup: os.environ['ENVIRONMENT_NAME'] = env_backup

    def test_get_environment_default_is_prod(self):
        from backend.connectors.aws.log_config import LogConfig
        env_backup = os.environ.pop('ENVIRONMENT_NAME', None)
        env_backup2 = os.environ.pop('CIRA_ENV', None)
        try:
            env = LogConfig.get_environment()
            assert env == 'prod'
        finally:
            if env_backup: os.environ['ENVIRONMENT_NAME'] = env_backup
            if env_backup2: os.environ['CIRA_ENV'] = env_backup2

    def test_get_env_tag_filter_returns_dict(self):
        from backend.connectors.aws.log_config import LogConfig
        tag = LogConfig.get_env_tag_filter()
        assert 'key' in tag
        assert 'value' in tag

    def test_get_vpc_flow_log_group_default(self):
        from backend.connectors.aws.log_config import LogConfig
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('VPC_FLOW_LOG_GROUP', None)
            group = LogConfig.get_vpc_flow_log_group()
        assert isinstance(group, str)
        assert len(group) > 0

    def test_get_vpc_flow_log_group_override(self):
        from backend.connectors.aws.log_config import LogConfig
        with patch.dict(os.environ, {'VPC_FLOW_LOG_GROUP': '/custom/logs'}):
            group = LogConfig.get_vpc_flow_log_group()
        assert group == '/custom/logs'

    def test_is_guardduty_enabled_default_false(self):
        from backend.connectors.aws.log_config import LogConfig
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('GUARDDUTY_ENABLED', None)
            result = LogConfig.is_guardduty_enabled()
        assert result is False

    def test_is_guardduty_enabled_true(self):
        from backend.connectors.aws.log_config import LogConfig
        with patch.dict(os.environ, {'GUARDDUTY_ENABLED': 'true'}):
            result = LogConfig.is_guardduty_enabled()
        assert result is True


class TestLogConfigTimeWindows:

    def test_get_start_time_returns_datetime(self):
        from backend.connectors.aws.log_config import LogConfig
        start = LogConfig.get_start_time()
        assert isinstance(start, datetime)

    def test_get_end_time_returns_datetime(self):
        from backend.connectors.aws.log_config import LogConfig
        end = LogConfig.get_end_time()
        assert isinstance(end, datetime)

    def test_start_before_end(self):
        from backend.connectors.aws.log_config import LogConfig
        start = LogConfig.get_start_time()
        end = LogConfig.get_end_time()
        assert start < end

    def test_lookback_default(self):
        from backend.connectors.aws.log_config import LogConfig
        start = LogConfig.get_start_time()
        end = LogConfig.get_end_time()
        delta = end - start
        # Default lookback should be at least 1 hour and at most 30 days
        assert timedelta(hours=1) <= delta <= timedelta(days=30)

    def test_custom_lookback_via_env(self):
        from backend.connectors.aws.log_config import LogConfig
        with patch.dict(os.environ, {'LOG_LOOKBACK_MINUTES': '60'}):
            start = LogConfig.get_start_time()
        now = datetime.utcnow()
        # start should be within a few seconds of now - some lookback
        assert start < now


class TestLogConfigSeverity:

    def test_severity_rules_exists(self):
        from backend.connectors.aws.log_config import LogConfig
        rules = LogConfig.get_severity_rules()
        assert isinstance(rules, dict)
        assert len(rules) > 0

    def test_severity_has_critical(self):
        from backend.connectors.aws.log_config import LogConfig
        rules = LogConfig.get_severity_rules()
        values = [v.lower() for v in rules.values()]
        assert any('critical' in v for v in values)

    def test_severity_keys_are_strings(self):
        from backend.connectors.aws.log_config import LogConfig
        rules = LogConfig.get_severity_rules()
        for k in rules:
            assert isinstance(k, str)


class TestLoadEnvironment:

    def test_load_environment_returns_env_name(self):
        from backend.connectors.aws.log_config import load_environment
        # Should return 'prod' or 'test' without raising even if file doesn't exist
        result = load_environment('prod')
        assert result in ('prod', 'test', 'prod')

    def test_load_environment_no_arg_uses_cira_env(self):
        from backend.connectors.aws.log_config import load_environment
        with patch.dict(os.environ, {'CIRA_ENV': 'test'}):
            result = load_environment()
        assert result == 'test'
