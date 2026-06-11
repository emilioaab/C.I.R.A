"""
Tests for log_format helpers: classify_ip, ip_intel_label, short_principal,
format_message, escalate_severity. No AWS or DB required.
"""

import pytest


# ============================================================================
# classify_ip
# ============================================================================

class TestClassifyIp:

    def test_empty_returns_empty(self):
        from backend.connectors.aws.log_format import classify_ip
        assert classify_ip('') == []
        assert classify_ip(None) == []

    def test_tor_exit_tagged(self):
        from backend.connectors.aws.log_format import classify_ip
        assert 'tor-exit' in classify_ip('185.220.101.47')

    def test_known_c2_tagged(self):
        from backend.connectors.aws.log_format import classify_ip
        assert 'known-c2' in classify_ip('45.95.169.143')

    def test_mining_pool_tagged(self):
        from backend.connectors.aws.log_format import classify_ip
        assert 'mining-pool' in classify_ip('144.76.119.56')

    def test_rfc1918_10(self):
        from backend.connectors.aws.log_format import classify_ip
        assert 'rfc1918' in classify_ip('10.0.1.5')

    def test_rfc1918_192(self):
        from backend.connectors.aws.log_format import classify_ip
        assert 'rfc1918' in classify_ip('192.168.1.1')

    def test_rfc1918_172(self):
        from backend.connectors.aws.log_format import classify_ip
        assert 'rfc1918' in classify_ip('172.16.0.1')

    def test_loopback(self):
        from backend.connectors.aws.log_format import classify_ip
        assert 'loopback' in classify_ip('127.0.0.1')

    def test_link_local(self):
        from backend.connectors.aws.log_format import classify_ip
        assert 'link-local' in classify_ip('169.254.1.1')

    def test_multicast(self):
        from backend.connectors.aws.log_format import classify_ip
        assert 'multicast' in classify_ip('224.0.0.1')

    def test_cgnat(self):
        from backend.connectors.aws.log_format import classify_ip
        assert 'cgnat' in classify_ip('100.64.0.1')

    def test_test_net(self):
        from backend.connectors.aws.log_format import classify_ip
        assert 'test-net' in classify_ip('192.0.2.1')
        assert 'test-net' in classify_ip('198.51.100.1')
        assert 'test-net' in classify_ip('203.0.113.42')

    def test_public_no_tags(self):
        from backend.connectors.aws.log_format import classify_ip
        assert classify_ip('8.8.8.8') == []

    def test_invalid_ip_returns_tags_already_built(self):
        from backend.connectors.aws.log_format import classify_ip
        # 'not-an-ip' returns [] because it's not in any IOC table either
        assert classify_ip('not-an-ip') == []

    def test_ignored_constants(self):
        from backend.connectors.aws.log_format import classify_ip
        assert classify_ip('0.0.0.0') == []
        assert classify_ip('-') == []
        assert classify_ip('AWS Internal') == []


class TestIpIntelLabel:

    def test_tor_label(self):
        from backend.connectors.aws.log_format import ip_intel_label
        out = ip_intel_label('185.220.101.47')
        assert out.startswith('[')
        assert 'tor-exit' in out

    def test_no_tags_returns_empty(self):
        from backend.connectors.aws.log_format import ip_intel_label
        assert ip_intel_label('8.8.8.8') == ''


# ============================================================================
# short_principal
# ============================================================================

class TestShortPrincipal:

    def test_none_returns_unknown(self):
        from backend.connectors.aws.log_format import short_principal
        assert short_principal(None) == 'unknown'

    def test_empty_returns_unknown(self):
        from backend.connectors.aws.log_format import short_principal
        assert short_principal('') == 'unknown'

    def test_root_arn(self):
        from backend.connectors.aws.log_format import short_principal
        assert short_principal('arn:aws:iam::123:root') == 'root'

    def test_root_bare(self):
        from backend.connectors.aws.log_format import short_principal
        assert short_principal('root') == 'root'

    def test_iam_user_arn(self):
        from backend.connectors.aws.log_format import short_principal
        out = short_principal('arn:aws:iam::123456789012:user/alice')
        assert out == 'user/alice'

    def test_assumed_role_with_session(self):
        from backend.connectors.aws.log_format import short_principal
        out = short_principal('arn:aws:sts::123:assumed-role/Admin/myssession')
        assert 'role/Admin' in out
        assert 'myssession' in out

    def test_assumed_role_no_session(self):
        from backend.connectors.aws.log_format import short_principal
        out = short_principal('arn:aws:sts::123:assumed-role/JustRole')
        assert out == 'role/JustRole'

    def test_iam_role_arn(self):
        from backend.connectors.aws.log_format import short_principal
        out = short_principal('arn:aws:iam::123:role/MyRole')
        assert out == 'role/MyRole'

    def test_iam_policy_arn(self):
        from backend.connectors.aws.log_format import short_principal
        out = short_principal('arn:aws:iam::123:policy/MyPolicy')
        assert out == 'policy/MyPolicy'

    def test_unrecognised_returned_as_is(self):
        from backend.connectors.aws.log_format import short_principal
        assert short_principal('something-else') == 'something-else'


# ============================================================================
# format_message
# ============================================================================

class TestFormatMessage:

    def test_basic_success(self):
        from backend.connectors.aws.log_format import format_message
        out = format_message(
            service='iam', action='ConsoleLogin', status='success',
            principal='arn:aws:iam::123:user/alice',
        )
        assert 'iam:ConsoleLogin' in out
        assert 'SUCCESS' in out
        assert 'user/alice' in out

    def test_failure_status(self):
        from backend.connectors.aws.log_format import format_message
        out = format_message(
            service='iam', action='X', status='failure',
            principal='root',
        )
        assert 'FAILURE' in out

    def test_unknown_status(self):
        from backend.connectors.aws.log_format import format_message
        out = format_message(
            service='iam', action='X', status='weird',
        )
        assert 'UNKNOWN' in out

    def test_with_src_ip_and_tor_label(self):
        from backend.connectors.aws.log_format import format_message
        out = format_message(
            service='iam', action='Login', status='success',
            principal='root', src_ip='185.220.101.47',
        )
        assert '@ 185.220.101.47' in out
        assert 'tor-exit' in out

    def test_with_mfa_used_true(self):
        from backend.connectors.aws.log_format import format_message
        out = format_message(
            service='iam', action='Login', status='success',
            principal='user', mfa_used=True,
        )
        assert 'mfa' in out

    def test_with_mfa_used_false(self):
        from backend.connectors.aws.log_format import format_message
        out = format_message(
            service='iam', action='Login', status='success',
            principal='user', mfa_used=False,
        )
        assert 'no-mfa' in out

    def test_with_user_agent_truncated(self):
        from backend.connectors.aws.log_format import format_message
        long_ua = 'x' * 200
        out = format_message(
            service='s', action='a', status='success',
            principal='p', user_agent=long_ua,
        )
        # Should be truncated to 80 chars in the UA= section
        assert 'UA=' in out

    def test_with_error_code(self):
        from backend.connectors.aws.log_format import format_message
        out = format_message(
            service='iam', action='Login', status='failure',
            error_code='AccessDenied',
        )
        assert 'error=AccessDenied' in out

    def test_with_error_message_truncated(self):
        from backend.connectors.aws.log_format import format_message
        out = format_message(
            service='iam', action='X', status='failure',
            error_message='msg ' + 'x' * 500,
        )
        assert 'error=' in out
        # Truncated to 140 chars approx with '...'
        assert '...' in out

    def test_with_resource_id_truncated(self):
        from backend.connectors.aws.log_format import format_message
        long_rid = 'r' * 200
        out = format_message(
            service='s3', action='GetObject', status='success',
            principal='u', resource_id=long_rid,
        )
        assert '-> ' in out
        assert '...' in out

    def test_with_target_principal(self):
        from backend.connectors.aws.log_format import format_message
        out = format_message(
            service='iam', action='Attach', status='success',
            principal='root', target_principal='arn:aws:iam::123:user/bob',
        )
        assert '-> user/bob' in out

    def test_with_extra_dict_truncated(self):
        from backend.connectors.aws.log_format import format_message
        out = format_message(
            service='s', action='a', status='success', principal='p',
            extra={'key1': 'val1', 'empty': '', 'none': None, 'long': 'x' * 200},
        )
        assert 'key1=val1' in out
        assert 'empty=' not in out
        assert 'none=' not in out

    def test_with_extra_tags(self):
        from backend.connectors.aws.log_format import format_message
        out = format_message(
            service='s', action='a', status='success', principal='p',
            extra_tags=['guardduty', 'critical'],
        )
        assert '[guardduty, critical]' in out


# ============================================================================
# escalate_severity
# ============================================================================

class TestEscalateSeverity:

    def test_unknown_level_returned_as_is(self):
        from backend.connectors.aws.log_format import escalate_severity
        assert escalate_severity('bogus') == 'bogus'

    def test_none_default_info(self):
        from backend.connectors.aws.log_format import escalate_severity
        assert escalate_severity(None) == 'info'

    def test_tor_bumps(self):
        from backend.connectors.aws.log_format import escalate_severity
        assert escalate_severity('info', src_ip='185.220.101.47') == 'low'

    def test_root_bumps(self):
        from backend.connectors.aws.log_format import escalate_severity
        assert escalate_severity('info', principal='root') == 'low'

    def test_no_mfa_bumps(self):
        from backend.connectors.aws.log_format import escalate_severity
        assert escalate_severity('info', mfa_used=False) == 'low'

    def test_root_arn_bumps(self):
        from backend.connectors.aws.log_format import escalate_severity
        assert escalate_severity('info', principal='arn:aws:iam::123:root') == 'low'

    def test_three_bumps_at_once(self):
        from backend.connectors.aws.log_format import escalate_severity
        out = escalate_severity('info', src_ip='185.220.101.47',
                                principal='root', mfa_used=False)
        # info(0) + 3 = high(3)
        assert out == 'high'

    def test_caps_at_critical(self):
        from backend.connectors.aws.log_format import escalate_severity
        out = escalate_severity('high', src_ip='185.220.101.47',
                                principal='root', mfa_used=False)
        assert out == 'critical'

    def test_no_bumps_when_neutral(self):
        from backend.connectors.aws.log_format import escalate_severity
        assert escalate_severity('medium', src_ip='8.8.8.8') == 'medium'
