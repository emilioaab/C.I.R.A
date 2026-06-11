"""
Tests for AWSAssessment - covers IAM, network, storage, compliance, logging,
and resource mapping checks. All boto3 clients are mocked.
"""

import os
import pytest
from datetime import datetime, timedelta
from unittest.mock import patch, MagicMock

os.environ.setdefault('AWS_DEFAULT_REGION', 'us-east-1')


@pytest.fixture
def assessor():
    """AWSAssessment with all boto3 clients pre-mocked."""
    with patch('boto3.client', return_value=MagicMock()):
        from backend.connectors.aws.assessment import AWSAssessment
        a = AWSAssessment(region='us-east-1', environment='test')
        # Replace all aws clients with fresh MagicMocks so each test can set
        # behaviour without interfering with sibling tests.
        a.iam = MagicMock()
        a.ec2 = MagicMock()
        a.s3 = MagicMock()
        a.cloudtrail = MagicMock()
        a.logs = MagicMock()
        a.rds = MagicMock()
        a.elb = MagicMock()
        return a


# ============================================================================
# add_finding & basic init
# ============================================================================

class TestAssessmentBasics:

    def test_init_sets_region_and_env(self, assessor):
        assert assessor.region == 'us-east-1'
        assert assessor.environment == 'test'

    def test_findings_starts_empty(self, assessor):
        assert assessor.findings == []

    def test_add_finding_appends(self, assessor):
        from backend.connectors.aws.assessment import Severity, Status
        f = assessor.add_finding(
            check_id='X', check_title='t', service='iam',
            severity=Severity.HIGH, status=Status.FAIL,
            resource_id='r', resource_type='rt',
            description='d', remediation='rem',
        )
        assert f in assessor.findings
        assert f.severity == 'HIGH'
        assert f.status == 'FAIL'
        assert f.environment == 'test'

    def test_add_finding_default_threat_score(self, assessor):
        from backend.connectors.aws.assessment import Severity, Status
        f = assessor.add_finding(
            check_id='X', check_title='t', service='iam',
            severity=Severity.LOW, status=Status.PASS,
            resource_id='r', resource_type='rt',
            description='d', remediation='rem',
        )
        assert f.threat_score == 50

    def test_init_handles_boto3_error(self):
        with patch('boto3.client', side_effect=Exception('no creds')):
            from backend.connectors.aws.assessment import AWSAssessment
            # __init__ catches the error and prints it - object still constructs
            a = AWSAssessment()
        assert a.findings == []


# ============================================================================
# IAM checks
# ============================================================================

class TestIAMChecks:

    def test_check_root_mfa_fails_when_disabled(self, assessor):
        assessor.iam.get_credential_report.return_value = {
            'Content': b'header\n<root_account>,arn,date,false,...\n',
        }
        assessor._check_root_mfa()
        ids = [f.check_id for f in assessor.findings]
        assert 'AWS_IAM_001' in ids
        f = next(f for f in assessor.findings if f.check_id == 'AWS_IAM_001')
        assert f.status == 'FAIL'

    def test_check_root_mfa_passes_when_enabled(self, assessor):
        assessor.iam.get_credential_report.return_value = {
            'Content': b'header\n<root_account>,arn,date,true,...\n',
        }
        assessor._check_root_mfa()
        f = next(f for f in assessor.findings if f.check_id == 'AWS_IAM_001')
        assert f.status == 'PASS'

    def test_check_root_mfa_handles_exception(self, assessor):
        assessor.iam.get_credential_report.side_effect = Exception('denied')
        # Should not raise
        assessor._check_root_mfa()
        assert all(f.check_id != 'AWS_IAM_001' for f in assessor.findings)

    def test_check_iam_users_no_mfa(self, assessor):
        assessor.iam.list_users.return_value = {'Users': [{'UserName': 'alice'}]}
        assessor.iam.list_mfa_devices.return_value = {'MFADevices': []}
        assessor._check_iam_users()
        f = next(f for f in assessor.findings if f.check_id == 'AWS_IAM_002')
        assert f.status == 'FAIL'

    def test_check_iam_users_with_mfa(self, assessor):
        assessor.iam.list_users.return_value = {'Users': [{'UserName': 'bob'}]}
        assessor.iam.list_mfa_devices.return_value = {'MFADevices': [{'SerialNumber': 'x'}]}
        assessor._check_iam_users()
        f = next(f for f in assessor.findings if f.check_id == 'AWS_IAM_002')
        assert f.status == 'PASS'

    def test_check_iam_users_handles_exception(self, assessor):
        assessor.iam.list_users.side_effect = Exception('denied')
        assessor._check_iam_users()
        assert assessor.findings == []

    def test_check_iam_policies_wildcard_fails(self, assessor):
        assessor.iam.list_policies.return_value = {
            'Policies': [{'PolicyName': 'admin', 'Arn': 'arn:x', 'DefaultVersionId': 'v1'}]
        }
        assessor.iam.get_policy_version.return_value = {
            'PolicyVersion': {
                'Document': {'Statement': [{'Effect': 'Allow', 'Action': '*'}]}
            }
        }
        assessor._check_iam_policies()
        f = next(f for f in assessor.findings if f.check_id == 'AWS_IAM_003')
        assert f.status == 'FAIL'

    def test_check_iam_policies_skips_when_no_wildcard(self, assessor):
        assessor.iam.list_policies.return_value = {
            'Policies': [{'PolicyName': 'narrow', 'Arn': 'arn:x', 'DefaultVersionId': 'v1'}]
        }
        assessor.iam.get_policy_version.return_value = {
            'PolicyVersion': {
                'Document': {'Statement': [{'Effect': 'Allow', 'Action': ['s3:GetObject']}]}
            }
        }
        assessor._check_iam_policies()
        assert all(f.check_id != 'AWS_IAM_003' for f in assessor.findings)

    def test_check_iam_policies_handles_exception(self, assessor):
        assessor.iam.list_policies.side_effect = Exception('denied')
        assessor._check_iam_policies()
        assert assessor.findings == []

    def test_check_access_keys_old_key(self, assessor):
        old_date = datetime.utcnow() - timedelta(days=120)
        assessor.iam.list_users.return_value = {'Users': [{'UserName': 'alice'}]}
        assessor.iam.list_access_keys.return_value = {
            'AccessKeyMetadata': [{'AccessKeyId': 'AKIA123', 'CreateDate': old_date}]
        }
        assessor._check_access_keys()
        f = next(f for f in assessor.findings if f.check_id == 'AWS_IAM_004')
        assert f.status == 'FAIL'

    def test_check_access_keys_recent_key_skipped(self, assessor):
        recent = datetime.utcnow() - timedelta(days=10)
        assessor.iam.list_users.return_value = {'Users': [{'UserName': 'alice'}]}
        assessor.iam.list_access_keys.return_value = {
            'AccessKeyMetadata': [{'AccessKeyId': 'AKIA123', 'CreateDate': recent}]
        }
        assessor._check_access_keys()
        assert all(f.check_id != 'AWS_IAM_004' for f in assessor.findings)

    def test_check_access_keys_handles_exception(self, assessor):
        assessor.iam.list_users.side_effect = Exception('denied')
        assessor._check_access_keys()
        assert assessor.findings == []

    def test_assess_iam_runs_all_checks(self, assessor):
        # Just make sure no crash and returns list slice
        assessor.iam.get_credential_report.side_effect = Exception('skip')
        assessor.iam.list_users.side_effect = Exception('skip')
        assessor.iam.list_policies.side_effect = Exception('skip')
        out = assessor.assess_iam()
        assert isinstance(out, list)


# ============================================================================
# Network checks
# ============================================================================

class TestNetworkChecks:

    def test_check_security_groups_ssh_open(self, assessor):
        assessor.ec2.describe_security_groups.return_value = {
            'SecurityGroups': [{
                'GroupId': 'sg-abc',
                'IpPermissions': [{
                    'FromPort': 22, 'ToPort': 22,
                    'IpRanges': [{'CidrIp': '0.0.0.0/0'}],
                }],
            }]
        }
        assessor._check_security_groups()
        f = next(f for f in assessor.findings if f.check_id == 'AWS_EC2_001')
        assert f.status == 'FAIL'
        assert f.severity == 'CRITICAL'

    def test_check_security_groups_restricted(self, assessor):
        assessor.ec2.describe_security_groups.return_value = {
            'SecurityGroups': [{
                'GroupId': 'sg-abc',
                'IpPermissions': [{
                    'FromPort': 22, 'ToPort': 22,
                    'IpRanges': [{'CidrIp': '10.0.0.0/24'}],
                }],
            }]
        }
        assessor._check_security_groups()
        assert all(f.check_id != 'AWS_EC2_001' for f in assessor.findings)

    def test_check_security_groups_handles_error(self, assessor):
        assessor.ec2.describe_security_groups.side_effect = Exception('denied')
        assessor._check_security_groups()
        assert assessor.findings == []

    def test_check_nacls_default_pass(self, assessor):
        assessor.ec2.describe_network_acls.return_value = {
            'NetworkAcls': [{'NetworkAclId': 'acl-1', 'Entries': [{}, {}]}]
        }
        assessor._check_nacls()
        f = next(f for f in assessor.findings if f.check_id == 'AWS_VPC_001')
        assert f.status == 'PASS'

    def test_check_nacls_handles_error(self, assessor):
        assessor.ec2.describe_network_acls.side_effect = Exception('denied')
        assessor._check_nacls()
        assert assessor.findings == []

    def test_check_vpc_flow_logs_missing(self, assessor):
        assessor.ec2.describe_vpcs.return_value = {'Vpcs': [{'VpcId': 'vpc-1'}]}
        assessor.ec2.describe_flow_logs.return_value = {'FlowLogs': []}
        assessor._check_vpc_flow_logs()
        f = next(f for f in assessor.findings if f.check_id == 'AWS_VPC_002')
        assert f.status == 'FAIL'

    def test_check_vpc_flow_logs_enabled(self, assessor):
        assessor.ec2.describe_vpcs.return_value = {'Vpcs': [{'VpcId': 'vpc-1'}]}
        assessor.ec2.describe_flow_logs.return_value = {'FlowLogs': [{'Id': 'fl-1'}]}
        assessor._check_vpc_flow_logs()
        assert all(f.check_id != 'AWS_VPC_002' for f in assessor.findings)

    def test_check_vpc_flow_logs_handles_error(self, assessor):
        assessor.ec2.describe_vpcs.side_effect = Exception('denied')
        assessor._check_vpc_flow_logs()
        assert assessor.findings == []

    def test_assess_network_runs(self, assessor):
        assessor.ec2.describe_security_groups.side_effect = Exception('skip')
        assessor.ec2.describe_network_acls.side_effect = Exception('skip')
        assessor.ec2.describe_vpcs.side_effect = Exception('skip')
        out = assessor.assess_network()
        assert isinstance(out, list)


# ============================================================================
# Storage checks
# ============================================================================

class TestStorageChecks:

    def test_check_s3_buckets_not_fully_blocked(self, assessor):
        assessor.s3.list_buckets.return_value = {'Buckets': [{'Name': 'mybucket'}]}
        assessor.s3.get_public_access_block.return_value = {
            'PublicAccessBlockConfiguration': {
                'BlockPublicAcls': False, 'IgnorePublicAcls': False,
                'BlockPublicPolicy': False, 'RestrictPublicBuckets': False,
            }
        }
        assessor._check_s3_buckets()
        f = next(f for f in assessor.findings if f.check_id == 'AWS_S3_001')
        assert f.status == 'FAIL'

    def test_check_s3_buckets_no_pab_uses_fallback_finding(self, assessor):
        assessor.s3.list_buckets.return_value = {'Buckets': [{'Name': 'mybucket'}]}
        assessor.s3.get_public_access_block.side_effect = Exception('NoSuchPublicAccessBlock')
        assessor._check_s3_buckets()
        f = next(f for f in assessor.findings if f.check_id == 'AWS_S3_001')
        assert f.status == 'FAIL'

    def test_check_s3_buckets_handles_error(self, assessor):
        assessor.s3.list_buckets.side_effect = Exception('denied')
        assessor._check_s3_buckets()
        assert assessor.findings == []

    def test_check_rds_unencrypted(self, assessor):
        assessor.rds.describe_db_instances.return_value = {
            'DBInstances': [{
                'DBInstanceIdentifier': 'db-1', 'StorageEncrypted': False,
            }]
        }
        assessor._check_rds_databases()
        f = next(f for f in assessor.findings if f.check_id == 'AWS_RDS_001')
        assert f.status == 'FAIL'

    def test_check_rds_encrypted(self, assessor):
        assessor.rds.describe_db_instances.return_value = {
            'DBInstances': [{
                'DBInstanceIdentifier': 'db-1', 'StorageEncrypted': True,
            }]
        }
        assessor._check_rds_databases()
        assert all(f.check_id != 'AWS_RDS_001' for f in assessor.findings)

    def test_check_rds_handles_error(self, assessor):
        assessor.rds.describe_db_instances.side_effect = Exception('denied')
        assessor._check_rds_databases()
        assert assessor.findings == []

    def test_assess_storage_runs(self, assessor):
        assessor.s3.list_buckets.side_effect = Exception('skip')
        assessor.rds.describe_db_instances.side_effect = Exception('skip')
        out = assessor.assess_storage()
        assert isinstance(out, list)


# ============================================================================
# Resource mapping
# ============================================================================

class TestResourceMapping:

    def test_map_ec2(self, assessor):
        assessor.ec2.describe_instances.return_value = {
            'Reservations': [{
                'Instances': [{
                    'InstanceId': 'i-1', 'InstanceType': 't2.micro',
                    'State': {'Name': 'running'},
                    'SecurityGroups': [], 'Tags': [{'Key': 'env', 'Value': 'prod'}],
                }]
            }]
        }
        out = assessor._map_ec2()
        assert out[0]['instance_id'] == 'i-1'
        assert out[0]['tags']['env'] == 'prod'

    def test_map_ec2_error_returns_empty(self, assessor):
        assessor.ec2.describe_instances.side_effect = Exception('denied')
        assert assessor._map_ec2() == []

    def test_map_s3(self, assessor):
        assessor.s3.list_buckets.return_value = {
            'Buckets': [{'Name': 'b1', 'CreationDate': datetime(2026, 1, 1)}]
        }
        out = assessor._map_s3()
        assert out[0]['bucket_name'] == 'b1'

    def test_map_s3_error_returns_empty(self, assessor):
        assessor.s3.list_buckets.side_effect = Exception('denied')
        assert assessor._map_s3() == []

    def test_map_rds(self, assessor):
        assessor.rds.describe_db_instances.return_value = {
            'DBInstances': [{
                'DBInstanceIdentifier': 'db1', 'Engine': 'postgres',
                'DBInstanceClass': 'db.t3.micro', 'DBInstanceStatus': 'available',
            }]
        }
        out = assessor._map_rds()
        assert out[0]['db_identifier'] == 'db1'

    def test_map_rds_error_returns_empty(self, assessor):
        assessor.rds.describe_db_instances.side_effect = Exception('denied')
        assert assessor._map_rds() == []

    def test_map_iam_roles(self, assessor):
        assessor.iam.list_roles.return_value = {
            'Roles': [{
                'RoleName': 'r1', 'Arn': 'arn:r1',
                'CreateDate': datetime(2026, 1, 1),
            }]
        }
        out = assessor._map_iam_roles()
        assert out[0]['role_name'] == 'r1'

    def test_map_iam_roles_error_returns_empty(self, assessor):
        assessor.iam.list_roles.side_effect = Exception('denied')
        assert assessor._map_iam_roles() == []

    def test_map_elb(self, assessor):
        assessor.elb.describe_load_balancers.return_value = {
            'LoadBalancers': [{
                'LoadBalancerName': 'lb1', 'Scheme': 'internet-facing',
                'State': {'Code': 'active'},
            }]
        }
        out = assessor._map_elb()
        assert out[0]['lb_name'] == 'lb1'

    def test_map_elb_error_returns_empty(self, assessor):
        assessor.elb.describe_load_balancers.side_effect = Exception('denied')
        assert assessor._map_elb() == []

    def test_assess_resources_returns_dict(self, assessor):
        assessor.ec2.describe_instances.return_value = {'Reservations': []}
        assessor.s3.list_buckets.return_value = {'Buckets': []}
        assessor.rds.describe_db_instances.return_value = {'DBInstances': []}
        assessor.iam.list_roles.return_value = {'Roles': []}
        assessor.elb.describe_load_balancers.return_value = {'LoadBalancers': []}
        out = assessor.assess_resources()
        assert 'ec2_instances' in out
        assert 's3_buckets' in out


# ============================================================================
# Compliance / logging
# ============================================================================

class TestComplianceAndLogging:

    def test_check_cloudtrail_no_trails(self, assessor):
        assessor.cloudtrail.describe_trails.return_value = {'trailList': []}
        assessor._check_cloudtrail()
        f = next(f for f in assessor.findings if f.check_id == 'AWS_CT_001')
        assert f.status == 'FAIL'

    def test_check_cloudtrail_logging_pass(self, assessor):
        assessor.cloudtrail.describe_trails.return_value = {
            'trailList': [{'Name': 't1', 'TrailARN': 'arn:t1'}]
        }
        assessor.cloudtrail.get_trail_status.return_value = {'IsLogging': True}
        assessor._check_cloudtrail()
        f = next(f for f in assessor.findings if f.check_id == 'AWS_CT_001')
        assert f.status == 'PASS'

    def test_check_cloudtrail_handles_error(self, assessor):
        assessor.cloudtrail.describe_trails.side_effect = Exception('denied')
        assessor._check_cloudtrail()
        assert assessor.findings == []

    def test_assess_compliance_runs(self, assessor):
        assessor.cloudtrail.describe_trails.side_effect = Exception('skip')
        out = assessor.assess_compliance()
        assert isinstance(out, list)

    def test_check_cloudwatch_logs_none(self, assessor):
        assessor.logs.describe_log_groups.return_value = {'logGroups': []}
        assessor._check_cloudwatch_logs()
        f = next(f for f in assessor.findings if f.check_id == 'AWS_LOG_001')
        assert f.status == 'FAIL'

    def test_check_cloudwatch_logs_present_no_finding(self, assessor):
        assessor.logs.describe_log_groups.return_value = {
            'logGroups': [{'logGroupName': '/aws/lambda/x'}]
        }
        assessor._check_cloudwatch_logs()
        assert all(f.check_id != 'AWS_LOG_001' for f in assessor.findings)

    def test_check_cloudwatch_logs_handles_error(self, assessor):
        assessor.logs.describe_log_groups.side_effect = Exception('denied')
        assessor._check_cloudwatch_logs()
        assert assessor.findings == []

    def test_assess_logging_runs(self, assessor):
        assessor.logs.describe_log_groups.side_effect = Exception('skip')
        out = assessor.assess_logging()
        assert isinstance(out, list)

    def test_collect_logs_placeholder(self, assessor):
        out = assessor.collect_logs()
        assert out['status'] == 'not_implemented'

    def test_deploy_forensics_placeholder(self, assessor):
        out = assessor.deploy_forensics('i-1')
        assert out['status'] == 'not_implemented'
        assert out['requires_elevated'] is True
