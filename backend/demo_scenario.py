"""
C.I.R.A - Multi-Tenant Demo Scenario Library

Loads a realistic, MSSP-style portfolio of 5+ companies into the database so
every part of the CIRA pipeline can be demonstrated end-to-end:

    CSPM findings  ->  CloudTrail attack timeline  ->  anomaly rules fire
                                                    ->  Velociraptor auto-IR

Each demo run picks a *randomised mix* of companies, with one always-breached
"headline incident" tenant plus several others in different states (mid-attack,
warnings-only, clean). Every company writes to its own assessment + account
namespace, so the dashboard renders a believable multi-tenant SOC view.

All log messages - demo and real - flow through `log_format.format_message`
so the wording, IP intel tagging (Tor/known-c2/rfc1918), MFA flags and
field order match what the real-AWS CloudTrail/CloudWatch normalisers
produce. A demo log line and a real log line are visually indistinguishable.

Scenario library:
    external_credential_compromise   - full breach, fires ANOM_001..008
    cloud_cryptominer                - SSH brute -> miner, fires 002/006/007
    insider_data_exfil               - after-hours mass S3 reads, fires 007/008
    leaked_keys_supply_chain         - leaked key + admin attach, fires 004/007/008
    public_s3_scraped                - misconfig + scraping volume, fires 005/007
    ransomware_staging               - privesc + lateral prep, fires 001/004/006
    mostly_clean_warnings            - CSPM noise, no incidents
    clean_baseline                   - healthy tenant, all-pass

Key invariants:
    • Every demo run includes EXACTLY ONE 'external_credential_compromise'
      company on the original TechCorp instance ID, so the rich Velociraptor
      forensic simulation in connectors/aws/forensics.py still fires.
    • Every account_id starts with 'demo-' so clear_demo_data() can wipe the
      whole portfolio with a single LIKE filter - no orphan rows.
"""

from __future__ import annotations

import os
import random
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable, Dict, List, Tuple
from zoneinfo import ZoneInfo

from backend.connectors.aws.log_format import format_message

_IL = ZoneInfo('Asia/Jerusalem')
def _now_il() -> datetime: return datetime.now(_IL)


# ============================================================================
# CONSTANTS - kept here so external code (forensics.py, tests) can import them
# ============================================================================

DEMO_ACCOUNT_PREFIX = 'demo-'

# Backwards-compatible singletons referenced by other modules.
DEMO_ACCOUNT       = 'demo-techcorp'                  # used by clear_demo_data + tests
DEMO_ASSESSMENT_ID = 'demo-techcorp-breach-latest'    # forensics rich-sim trigger
DEMO_INSTANCE_ID   = 'i-0abcdef123456789a'            # forensics rich-sim trigger

# Threat-intel IPs (also referenced by the formatter's static IOC table)
ATTACKER_TOR_IP    = '185.220.101.47'
ATTACKER_VPS_IP    = '45.95.169.143'


# ============================================================================
# COMPANY ROSTER - 8 tenants, 5-6 sampled per demo run
# ============================================================================

@dataclass
class Company:
    id: str                           # short slug used in account/asset names
    name: str
    industry: str
    aws_account_id: str               # 12-digit AWS-style ID
    region: str
    subnet_prefix: str                # e.g. '10.0.1.'  (private IPs in the demo)
    instance_id: str                  # primary EC2 instance for IR fallback
    web_host: str
    data_bucket: str
    backup_bucket: str
    employees: str
    breach_actor: str                 # IAM user used by the attacker scenarios
    insider_actor: str = ''           # disgruntled-employee scenarios

    @property
    def cira_account(self) -> str:
        """Internal CIRA account label - distinct from aws_account_id."""
        return f'{DEMO_ACCOUNT_PREFIX}{self.id}'

    @property
    def assessment_id(self) -> str:
        return f'{DEMO_ACCOUNT_PREFIX}{self.id}-latest'


COMPANIES: List[Company] = [
    Company('techcorp',   'TechCorp Solutions',     'SaaS',          '123456789012', 'us-east-1',
            '10.0.1.',  DEMO_INSTANCE_ID,           'techcorp-prod-web-01',
            'techcorp-customer-data-2024',          'techcorp-prod-backups',
            '250-500',  'backup-svc',               'sarah.kim'),
    Company('financehub', 'FinanceHub Capital',     'FinTech',       '234567890123', 'us-east-2',
            '10.10.5.', 'i-0c7e8a1d4b2f9e3c5',     'fhub-trading-01',
            'fhub-trade-archive',                   'fhub-dr-snapshots',
            '1000-5000','trader-bot',               'matt.chen'),
    Company('healthplus', 'HealthPlus Networks',    'Healthcare',    '345678901234', 'us-west-2',
            '10.20.3.', 'i-0a9d8c7b6e5f4a3b2',     'hplus-ehr-app-01',
            'hplus-patient-records',                'hplus-phi-archive',
            '500-1000', 'ehr-batch',                'dr.patel'),
    Company('retailgo',   'RetailGo Commerce',      'E-commerce',    '456789012345', 'eu-west-1',
            '10.30.7.', 'i-0b1f2e3d4c5b6a7d8',     'retailgo-checkout-01',
            'retailgo-orders-prod',                 'retailgo-pii-archive',
            '50-250',   'checkout-svc',             'emma.fischer'),
    Company('edutrust',   'EduTrust Academy',       'EdTech',        '567890123456', 'us-east-1',
            '10.40.2.', 'i-0e4f5d6c7b8a9d0e1',     'edutrust-lms-01',
            'edutrust-student-data',                'edutrust-coursework',
            '50-250',   'lms-integration',          'prof.nguyen'),
    Company('mediaflux',  'MediaFlux Studios',      'Media',         '678901234567', 'us-west-1',
            '10.50.9.', 'i-0f6e7d8c9b0a1b2c3',     'mediaflux-render-01',
            'mediaflux-master-content',             'mediaflux-archive-tier',
            '50-250',   'render-pipeline',          'jay.hawkins'),
    Company('logiwave',   'LogiWave Logistics',     'Logistics',     '789012345678', 'eu-central-1',
            '10.60.4.', 'i-0d8c9b0a1d2c3b4a5',     'logiwave-routing-01',
            'logiwave-shipments-prod',              'logiwave-customs-archive',
            '1000-5000','dispatch-bot',             'lukas.weber'),
    Company('voltgrid',   'VoltGrid Energy',        'Energy/IoT',    '890123456789', 'us-east-1',
            '10.70.6.', 'i-0c2b3a4d5e6f7a8b9',     'voltgrid-scada-01',
            'voltgrid-meter-readings',              'voltgrid-grid-snapshots',
            '250-500',  'scada-relay',              'ops.morales'),
]


# ============================================================================
# DATABASE HELPERS
# ============================================================================

def _db_session():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from backend.api.models import Base
    url = (
        f"postgresql://{os.getenv('DB_USER')}:{os.getenv('DB_PASSWORD')}"
        f"@{os.getenv('DB_HOST')}:{os.getenv('DB_PORT')}/{os.getenv('DB_NAME')}"
    )
    engine = create_engine(url)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def clear_demo_data(session=None) -> dict:
    """Remove all demo data (across every demo company) and open alerts/IRs."""
    own = session is None
    if own:
        session = _db_session()
    try:
        from backend.api.models import (
            Assessment, Finding, LogEvent,
            ComplianceStatus, AnomalyAlert, IRIncident, Resource,
        )

        # All demo accounts share the 'demo-' prefix on the cira account label
        like = f'{DEMO_ACCOUNT_PREFIX}%'

        demo_assessment_ids = [
            row[0] for row in
            session.query(Assessment.id).filter(Assessment.id.like(like)).all()
        ]

        if demo_assessment_ids:
            session.query(Finding).filter(
                Finding.assessment_id.in_(demo_assessment_ids)
            ).delete(synchronize_session=False)
            session.query(ComplianceStatus).filter(
                ComplianceStatus.assessment_id.in_(demo_assessment_ids)
            ).delete(synchronize_session=False)
            session.query(Assessment).filter(
                Assessment.id.in_(demo_assessment_ids)
            ).delete(synchronize_session=False)

        session.query(LogEvent).filter(
            LogEvent.account.like(like)
        ).delete(synchronize_session=False)

        # Match either: (a) the new schema where Resource.account is the
        # 'demo-<id>' tenant label, or (b) any pre-existing demo instance
        # whose resource_id matches one in the COMPANIES roster (legacy
        # rows used the AWS account_id in the 'account' column).
        legacy_instance_ids = [c.instance_id for c in COMPANIES]
        from sqlalchemy import or_
        session.query(Resource).filter(
            or_(
                Resource.account.like(like),
                Resource.resource_id.in_(legacy_instance_ids),
            )
        ).delete(synchronize_session=False)

        deleted_alerts = session.query(AnomalyAlert).filter(
            AnomalyAlert.status.in_(['open', 'acknowledged'])
        ).delete(synchronize_session=False)
        deleted_ir = session.query(IRIncident).filter(
            IRIncident.status.in_(['open', 'investigating'])
        ).delete(synchronize_session=False)

        session.commit()
        return {
            'assessments_cleared': len(demo_assessment_ids),
            'alerts_cleared':      deleted_alerts,
            'incidents_cleared':   deleted_ir,
        }
    finally:
        if own:
            session.close()


# ============================================================================
# RECORD BUILDERS - small helpers each scenario re-uses
# ============================================================================

def _make_finding(co: Company, *, check_id: str, title: str, service: str,
                  severity: str, status: str, resource_id: str, resource_type: str,
                  description: str, remediation: str, frameworks: list,
                  threat_score: int, now: datetime) -> dict:
    from backend.api.models import Finding
    return dict(
        finding=Finding(
            id=str(uuid.uuid4()),
            assessment_id=co.assessment_id,
            check_id=check_id,
            check_title=title,
            service=service,
            severity=severity,
            status=status,
            resource_id=resource_id,
            resource_type=resource_type,
            region=co.region,
            description=description,
            remediation=remediation,
            frameworks=frameworks,
            threat_score=threat_score,
            timestamp=now,
        )
    )


def _make_event(co: Company, *, mins_ago: float, service: str, action: str,
                principal: str, principal_type: str, status: str, severity: str,
                resource_id: str, resource_type: str,
                src_ip: str = None, user_agent: str = None,
                mfa_used=None, error_code: str = None,
                details: dict = None,
                ts_override: datetime = None,
                target_principal: str = None,
                extra_msg: dict = None,
                now: datetime):
    """Build a LogEvent whose `message` is rendered by the SOC formatter."""
    from backend.api.models import LogEvent

    # Pretty action name for the message head - eventName style ("CreateUser",
    # "StopLogging", "GetObject"), not the normalised action verb.
    pretty_action = (details or {}).get('eventName') or _pretty_action(action)

    ts = ts_override or (now - timedelta(minutes=mins_ago))
    msg = format_message(
        service=service,
        action=pretty_action,
        status=status,
        principal=principal,
        src_ip=src_ip,
        user_agent=user_agent,
        mfa_used=mfa_used,
        error_code=error_code,
        resource_id=resource_id,
        target_principal=target_principal,
        extra=extra_msg,
    )

    return LogEvent(
        id=str(uuid.uuid4()),
        timestamp=ts,
        source='cloudtrail',
        account=co.cira_account,
        region=co.region,
        service=service,
        action=action,
        principal=principal,
        principal_type=principal_type,
        status=status,
        severity=severity,
        resource_id=resource_id,
        resource_type=resource_type,
        message=msg,
        event_details=details or {},
    )


def _pretty_action(action: str) -> str:
    """Map the normalised verb back to a CloudTrail-style eventName."""
    return {
        'login':         'ConsoleLogin',
        'logout':        'Logout',
        'access_denied': 'AccessDenied',
        'attach':        'AttachUserPolicy',
        'detach':        'DetachUserPolicy',
        'create':        'Create',
        'delete':        'Delete',
        'modify':        'Modify',
        'sg_modify':     'AuthorizeSecurityGroupIngress',
        'policy_change': 'PutUserPolicy',
    }.get(action, action.title() or 'Action')


def _make_resource(co: Company) -> dict:
    """Build the primary EC2 resource for this company."""
    from backend.api.models import Resource
    return dict(resource=Resource(
        id=str(uuid.uuid4()),
        resource_id=co.instance_id,
        resource_type='ec2',
        account=co.cira_account,
        region=co.region,
        name=co.web_host,
        state='running',
        resource_metadata={
            'instance_id':  co.instance_id,
            'instance_type': 'c5.2xlarge',
            'state':         'running',
            'private_ip':    f'{co.subnet_prefix}50',
            'tags': {'Name': co.web_host, 'Env': 'prod', 'Tenant': co.id},
        },
    ))


# ============================================================================
# FINDING PACKS - re-usable CSPM finding bundles per posture profile
# ============================================================================

def _breach_findings(co: Company, now: datetime) -> Tuple[list, dict]:
    """Severe posture: 4 critical / 5 high / 3 medium / 4 pass."""
    f = lambda **kw: _make_finding(co, now=now, **kw)
    findings = [
        f(check_id='AWS_IAM_001', title='Root account MFA disabled',
          service='iam', severity='CRITICAL', status='FAIL',
          resource_id='root-account', resource_type='iam',
          description=f'Root account on {co.aws_account_id} has no MFA. Used in the active attack.',
          remediation='Enable hardware MFA on root immediately. Lock root credentials.',
          frameworks=['CIS', 'HIPAA', 'PCI-DSS'], threat_score=100),
        f(check_id='AWS_S3_001', title='S3 bucket publicly accessible',
          service='s3', severity='CRITICAL', status='FAIL',
          resource_id=co.data_bucket, resource_type='s3-bucket',
          description=f'Bucket {co.data_bucket} is publicly readable - customer PII exposed.',
          remediation='Enable Block Public Access. Remove public bucket policy.',
          frameworks=['CIS', 'GDPR', 'PCI-DSS'], threat_score=95),
        f(check_id='AWS_CT_001', title='CloudTrail logging disabled',
          service='cloudtrail', severity='CRITICAL', status='FAIL',
          resource_id='management-trail', resource_type='cloudtrail-trail',
          description='CloudTrail was stopped by the attacker to evade detection.',
          remediation='Re-enable CloudTrail. Restrict StopLogging via SCPs.',
          frameworks=['CIS', 'HIPAA', 'PCI-DSS'], threat_score=98),
        f(check_id='AWS_IAM_003', title='Administrator IAM policy attached to user',
          service='iam', severity='CRITICAL', status='FAIL',
          resource_id=f'arn:aws:iam::{co.aws_account_id}:user/{co.breach_actor}',
          resource_type='iam-user',
          description=f'AdministratorAccess attached to {co.breach_actor} during the active compromise.',
          remediation='Remove AdministratorAccess. Apply least-privilege. Rotate credentials.',
          frameworks=['CIS', 'PCI-DSS'], threat_score=95),
        f(check_id='AWS_EC2_001', title='SSH port open to 0.0.0.0/0',
          service='ec2', severity='HIGH', status='FAIL',
          resource_id='sg-0abc1234567890def', resource_type='security-group',
          description='Security group allows inbound SSH from any IP on port 22.',
          remediation='Restrict SSH to known IP ranges or use SSM Session Manager.',
          frameworks=['CIS', 'HIPAA'], threat_score=80),
        f(check_id='AWS_EC2_002', title='RDP port open to 0.0.0.0/0',
          service='ec2', severity='HIGH', status='FAIL',
          resource_id='sg-0def9876543210abc', resource_type='security-group',
          description='Security group allows inbound RDP from any IP on port 3389.',
          remediation='Restrict RDP via VPN or bastion host. Require MFA for remote access.',
          frameworks=['CIS', 'PCI-DSS'], threat_score=75),
        f(check_id='AWS_RDS_001', title='RDS instance not encrypted at rest',
          service='rds', severity='HIGH', status='FAIL',
          resource_id=f'{co.id}-prod-db', resource_type='rds-instance',
          description='Production database has no encryption - breached data is plaintext.',
          remediation='Create encrypted snapshot and restore. Enable encryption on new instances.',
          frameworks=['GDPR', 'HIPAA', 'PCI-DSS'], threat_score=70),
        f(check_id='AWS_IAM_002', title='IAM user without MFA',
          service='iam', severity='HIGH', status='FAIL',
          resource_id=co.breach_actor, resource_type='iam-user',
          description=f'Compromised user {co.breach_actor} had no MFA.',
          remediation='Enforce MFA for all IAM users with console access.',
          frameworks=['CIS', 'HIPAA'], threat_score=65),
        f(check_id='AWS_RDS_002', title='RDS instance publicly accessible',
          service='rds', severity='HIGH', status='FAIL',
          resource_id=f'{co.id}-analytics-db', resource_type='rds-instance',
          description=f'RDS {co.id}-analytics-db is publicly reachable.',
          remediation='Disable public access. Move DB to private subnet.',
          frameworks=['CIS', 'PCI-DSS'], threat_score=72),
        f(check_id='AWS_IAM_005', title='Weak IAM password policy',
          service='iam', severity='MEDIUM', status='FAIL',
          resource_id='account-password-policy', resource_type='iam',
          description='No minimum length, no uppercase, no symbol requirements.',
          remediation='Min 14 chars, require uppercase + symbols, 90-day rotation.',
          frameworks=['CIS', 'PCI-DSS'], threat_score=40),
        f(check_id='AWS_S3_003', title='S3 access logging disabled',
          service='s3', severity='MEDIUM', status='FAIL',
          resource_id=co.data_bucket, resource_type='s3-bucket',
          description='No access logs - cannot determine attacker access scope.',
          remediation='Enable S3 server access logging to a separate audit-only bucket.',
          frameworks=['GDPR', 'HIPAA'], threat_score=35),
        f(check_id='AWS_CT_002', title='CloudTrail log file validation disabled',
          service='cloudtrail', severity='MEDIUM', status='FAIL',
          resource_id='management-trail', resource_type='cloudtrail-trail',
          description='Log validation disabled - attacker may have tampered with audit logs.',
          remediation='Enable CloudTrail log file integrity validation.',
          frameworks=['CIS'], threat_score=30),
        f(check_id='AWS_S3_004', title='S3 bucket encryption at rest',
          service='s3', severity='HIGH', status='PASS',
          resource_id=f'{co.id}-internal-docs', resource_type='s3-bucket',
          description=f'Bucket {co.id}-internal-docs has SSE-S3 encryption enabled.',
          remediation='', frameworks=['HIPAA'], threat_score=0),
        f(check_id='AWS_IAM_007', title='IAM support role present',
          service='iam', severity='LOW', status='PASS',
          resource_id='AWSServiceRoleForSupport', resource_type='iam-role',
          description='Support role exists for AWS support case management.',
          remediation='', frameworks=['CIS'], threat_score=0),
        f(check_id='AWS_VPC_001', title='VPC Flow Logs enabled',
          service='vpc', severity='MEDIUM', status='PASS',
          resource_id=f'vpc-0{co.id[:6]}12345abcde', resource_type='vpc',
          description='VPC Flow Logs are enabled.',
          remediation='', frameworks=['CIS', 'HIPAA'], threat_score=0),
        f(check_id='AWS_RDS_003', title='RDS automated backups enabled',
          service='rds', severity='MEDIUM', status='PASS',
          resource_id=f'{co.id}-prod-db', resource_type='rds-instance',
          description='Automated backups enabled with 7-day retention.',
          remediation='', frameworks=['HIPAA', 'PCI-DSS'], threat_score=0),
    ]
    posture = dict(total_checks=28, passed=16, failed=12,
                   pass_rate='57.1%', critical=4, high=5, medium=3, low=0)
    return findings, posture


def _warning_findings(co: Company, now: datetime) -> Tuple[list, dict]:
    """Mid-tier posture: 0 critical / 2 high / 3 medium / lots of pass."""
    f = lambda **kw: _make_finding(co, now=now, **kw)
    findings = [
        f(check_id='AWS_IAM_002', title='IAM user without MFA',
          service='iam', severity='HIGH', status='FAIL',
          resource_id='dev-deploy', resource_type='iam-user',
          description='dev-deploy IAM user has console access without MFA.',
          remediation='Enforce MFA for all console-enabled users.',
          frameworks=['CIS', 'HIPAA'], threat_score=60),
        f(check_id='AWS_S3_005', title='S3 default encryption not enforced',
          service='s3', severity='HIGH', status='FAIL',
          resource_id=f'{co.id}-static-assets', resource_type='s3-bucket',
          description='Static-assets bucket allows uploads without SSE.',
          remediation='Set default bucket encryption to SSE-S3 or SSE-KMS.',
          frameworks=['CIS', 'GDPR'], threat_score=55),
        f(check_id='AWS_IAM_005', title='Weak IAM password policy',
          service='iam', severity='MEDIUM', status='FAIL',
          resource_id='account-password-policy', resource_type='iam',
          description='Password policy below CIS recommendations.',
          remediation='Min 14 chars, require uppercase + symbols.',
          frameworks=['CIS'], threat_score=35),
        f(check_id='AWS_CT_002', title='CloudTrail log file validation disabled',
          service='cloudtrail', severity='MEDIUM', status='FAIL',
          resource_id='management-trail', resource_type='cloudtrail-trail',
          description='Log file integrity validation is off.',
          remediation='Enable log file validation.',
          frameworks=['CIS'], threat_score=30),
        f(check_id='AWS_EC2_003', title='Unused security groups present',
          service='ec2', severity='MEDIUM', status='FAIL',
          resource_id='sg-0unused789', resource_type='security-group',
          description='3 security groups have no attached ENIs.',
          remediation='Delete unused security groups to reduce attack surface.',
          frameworks=['CIS'], threat_score=25),
        # Passes (realism)
        f(check_id='AWS_IAM_001', title='Root account MFA enabled',
          service='iam', severity='HIGH', status='PASS',
          resource_id='root-account', resource_type='iam',
          description='Root has hardware MFA enrolled.',
          remediation='', frameworks=['CIS'], threat_score=0),
        f(check_id='AWS_CT_001', title='CloudTrail enabled in all regions',
          service='cloudtrail', severity='HIGH', status='PASS',
          resource_id='management-trail', resource_type='cloudtrail-trail',
          description='Multi-region trail logging is active.',
          remediation='', frameworks=['CIS'], threat_score=0),
        f(check_id='AWS_VPC_001', title='VPC Flow Logs enabled',
          service='vpc', severity='MEDIUM', status='PASS',
          resource_id=f'vpc-0{co.id[:6]}12345abcde', resource_type='vpc',
          description='VPC Flow Logs enabled.',
          remediation='', frameworks=['CIS'], threat_score=0),
        f(check_id='AWS_RDS_003', title='RDS automated backups enabled',
          service='rds', severity='MEDIUM', status='PASS',
          resource_id=f'{co.id}-prod-db', resource_type='rds-instance',
          description='Automated backups, 7-day retention.',
          remediation='', frameworks=['HIPAA'], threat_score=0),
        f(check_id='AWS_S3_004', title='S3 bucket encryption at rest',
          service='s3', severity='HIGH', status='PASS',
          resource_id=co.data_bucket, resource_type='s3-bucket',
          description='Production bucket has SSE-KMS encryption.',
          remediation='', frameworks=['HIPAA'], threat_score=0),
    ]
    posture = dict(total_checks=22, passed=17, failed=5,
                   pass_rate='77.3%', critical=0, high=2, medium=3, low=0)
    return findings, posture


def _clean_findings(co: Company, now: datetime) -> Tuple[list, dict]:
    """Healthy posture: 0 critical / 0 high / 1 low / lots of pass."""
    f = lambda **kw: _make_finding(co, now=now, **kw)
    findings = [
        f(check_id='AWS_IAM_007', title='IAM access analyser enabled',
          service='iam', severity='LOW', status='FAIL',
          resource_id='access-analyser', resource_type='iam',
          description='IAM Access Analyser not enabled - recommended best practice.',
          remediation='Enable AWS IAM Access Analyser at the org level.',
          frameworks=['CIS'], threat_score=15),
        f(check_id='AWS_IAM_001', title='Root account MFA enabled',
          service='iam', severity='HIGH', status='PASS',
          resource_id='root-account', resource_type='iam',
          description='Root has hardware MFA enrolled.',
          remediation='', frameworks=['CIS'], threat_score=0),
        f(check_id='AWS_CT_001', title='CloudTrail enabled in all regions',
          service='cloudtrail', severity='HIGH', status='PASS',
          resource_id='management-trail', resource_type='cloudtrail-trail',
          description='Multi-region trail with file validation.',
          remediation='', frameworks=['CIS'], threat_score=0),
        f(check_id='AWS_VPC_001', title='VPC Flow Logs enabled',
          service='vpc', severity='MEDIUM', status='PASS',
          resource_id=f'vpc-0{co.id[:6]}12345abcde', resource_type='vpc',
          description='VPC Flow Logs enabled.',
          remediation='', frameworks=['CIS'], threat_score=0),
        f(check_id='AWS_S3_004', title='S3 bucket encryption at rest',
          service='s3', severity='HIGH', status='PASS',
          resource_id=co.data_bucket, resource_type='s3-bucket',
          description='SSE-KMS enabled.',
          remediation='', frameworks=['HIPAA'], threat_score=0),
        f(check_id='AWS_RDS_003', title='RDS automated backups enabled',
          service='rds', severity='MEDIUM', status='PASS',
          resource_id=f'{co.id}-prod-db', resource_type='rds-instance',
          description='Automated backups with 14-day retention.',
          remediation='', frameworks=['HIPAA'], threat_score=0),
        f(check_id='AWS_IAM_002', title='All IAM users have MFA',
          service='iam', severity='HIGH', status='PASS',
          resource_id='all-users', resource_type='iam-user',
          description='Every console-enabled user has MFA enrolled.',
          remediation='', frameworks=['CIS'], threat_score=0),
        f(check_id='AWS_GD_001', title='GuardDuty enabled',
          service='guardduty', severity='MEDIUM', status='PASS',
          resource_id='guardduty-detector', resource_type='guardduty',
          description='GuardDuty active across all regions.',
          remediation='', frameworks=['CIS'], threat_score=0),
    ]
    posture = dict(total_checks=24, passed=23, failed=1,
                   pass_rate='95.8%', critical=0, high=0, medium=0, low=1)
    return findings, posture


# ============================================================================
# SCENARIO LIBRARY
# ============================================================================

def scenario_external_credential_compromise(co: Company, now: datetime):
    """
    Full-stack external breach. Triggers ANOM_001..ANOM_008.

      attacker (Tor) -> root brute -> root compromise -> CT off ->
      admin attach -> SG opened -> off-hours backdoor IAM ->
      mass S3 exfil -> access-denied probes -> cryptominer launched
    """
    findings, posture = _breach_findings(co, now)
    resources = [_make_resource(co)]

    UA = 'python-requests/2.28.0'
    actor_arn = f'arn:aws:iam::{co.aws_account_id}:user/{co.breach_actor}'
    backdoor_arn = f'arn:aws:iam::{co.aws_account_id}:user/{co.id}-svc-backdoor'

    today_3am = now.replace(hour=3, minute=0, second=0, microsecond=0)
    if today_3am > now:
        today_3am -= timedelta(days=1)

    e = lambda **kw: _make_event(co, now=now, **kw)

    events = [
        # Phase 1 - brute force (T-58..T-53)  -> ANOM_002
        e(mins_ago=58, service='iam', action='login',
          principal='root', principal_type='root',
          status='failure', severity='high',
          resource_id='root-account', resource_type='iam',
          src_ip=ATTACKER_TOR_IP, user_agent=UA, mfa_used=False,
          error_code='MFATokenVerificationFailed',
          details={'eventName': 'ConsoleLogin', 'source_ip': ATTACKER_TOR_IP}),
        e(mins_ago=55, service='iam', action='login',
          principal='root', principal_type='root',
          status='failure', severity='high',
          resource_id='root-account', resource_type='iam',
          src_ip=ATTACKER_TOR_IP, user_agent=UA, mfa_used=False,
          error_code='MFATokenVerificationFailed',
          details={'eventName': 'ConsoleLogin', 'source_ip': ATTACKER_TOR_IP}),
        e(mins_ago=53, service='iam', action='login',
          principal='root', principal_type='root',
          status='failure', severity='high',
          resource_id='root-account', resource_type='iam',
          src_ip=ATTACKER_TOR_IP, user_agent=UA, mfa_used=False,
          error_code='MFATokenVerificationFailed',
          details={'eventName': 'ConsoleLogin', 'source_ip': ATTACKER_TOR_IP}),

        # Phase 2 - root compromise (T-50)  -> ANOM_001
        e(mins_ago=50, service='iam', action='login',
          principal='root', principal_type='root',
          status='success', severity='critical',
          resource_id='root-account', resource_type='iam',
          src_ip=ATTACKER_TOR_IP, user_agent=UA, mfa_used=False,
          details={'eventName': 'ConsoleLogin', 'source_ip': ATTACKER_TOR_IP,
                   'tor_exit': True, 'mfa_used': False}),

        # Phase 3 - kill audit trail (T-48)  -> ANOM_003
        e(mins_ago=48, service='cloudtrail', action='modify',
          principal='root', principal_type='root',
          status='success', severity='critical',
          resource_id=f'arn:aws:cloudtrail:{co.region}:{co.aws_account_id}:trail/management-trail',
          resource_type='cloudtrail-trail',
          src_ip=ATTACKER_TOR_IP, user_agent=UA,
          details={'eventName': 'StopLogging', 'trail_name': 'management-trail',
                   'note': 'StopLogging called by attacker to evade detection'},
          extra_msg={'trail': 'management-trail', 'note': 'AUDIT-EVASION'}),

        # Phase 4 - privilege escalation (T-45)  -> ANOM_004
        e(mins_ago=45, service='iam', action='attach',
          principal='root', principal_type='root',
          status='success', severity='high',
          resource_id=actor_arn, resource_type='iam-user',
          src_ip=ATTACKER_TOR_IP, user_agent=UA,
          target_principal=actor_arn,
          details={'eventName': 'AttachUserPolicy',
                   'policy_arn': 'arn:aws:iam::aws:policy/AdministratorAccess',
                   'policy_name': 'AdministratorAccess',
                   'target_user': co.breach_actor},
          extra_msg={'policy': 'AdministratorAccess'}),

        # Phase 5 - open firewall (T-42)  -> ANOM_006
        e(mins_ago=42, service='ec2', action='sg_modify',
          principal=actor_arn, principal_type='iam-user',
          status='success', severity='high',
          resource_id='sg-0abc1234567890def', resource_type='security-group',
          src_ip=ATTACKER_TOR_IP, user_agent=UA,
          details={'eventName': 'AuthorizeSecurityGroupIngress',
                   'port': 22, 'protocol': 'tcp', 'cidr': '0.0.0.0/0'},
          extra_msg={'port': '22/tcp', 'cidr': '0.0.0.0/0'}),

        # Phase 6 - backdoor IAM at 03:00 UTC  -> ANOM_008
        e(mins_ago=0, service='iam', action='create',
          principal=actor_arn, principal_type='iam-user',
          status='success', severity='medium',
          resource_id=backdoor_arn, resource_type='iam-user',
          src_ip=ATTACKER_TOR_IP, user_agent=UA,
          target_principal=backdoor_arn,
          details={'eventName': 'CreateUser',
                   'new_user': f'{co.id}-svc-backdoor', 'hour_utc': 3,
                   'outside_business_hours': True},
          ts_override=today_3am),
    ]

    # Phase 7 - mass S3 exfil (T-35..T-15)  -> ANOM_007
    for i in range(52):
        events.append(e(
            mins_ago=35 - i * 0.35, service='s3', action='describe',
            principal=actor_arn, principal_type='iam-user',
            status='success', severity='medium',
            resource_id=f'{co.data_bucket}/customers/records_{i:04d}.json.gz',
            resource_type='s3-object',
            src_ip=ATTACKER_TOR_IP, user_agent=UA,
            details={'eventName': 'GetObject',
                     'bucket': co.data_bucket,
                     'key':    f'customers/records_{i:04d}.json.gz',
                     'bytes_transferred': 51200},
            extra_msg={'bytes': '52KB'},
        ))

    # Phase 8 - access-denied probes (T-12..T-3)  -> ANOM_005
    for i in range(5):
        events.append(e(
            mins_ago=12 - i * 1.5, service='s3', action='access_denied',
            principal=backdoor_arn, principal_type='iam-user',
            status='failure', severity='medium',
            resource_id=f'{co.backup_bucket}/backups/db-dump-2026-{i:02d}.sql.gz',
            resource_type='s3-object',
            src_ip=ATTACKER_TOR_IP, user_agent=UA,
            error_code='AccessDenied',
            details={'eventName': 'GetObject',
                     'bucket': co.backup_bucket,
                     'key':    f'backups/db-dump-2026-{i:02d}.sql.gz'},
        ))

    # Phase 9 - cryptominer launched (T-5)
    events.append(e(
        mins_ago=5, service='ec2', action='create',
        principal=actor_arn, principal_type='iam-user',
        status='success', severity='critical',
        resource_id=co.instance_id, resource_type='ec2-instance',
        src_ip=ATTACKER_TOR_IP, user_agent=UA,
        details={'eventName': 'RunInstances',
                 'instance_type': 'c5.2xlarge', 'count': 3,
                 'ami': 'ami-0abcdef1234567890', 'region': co.region},
        extra_msg={'type': 'c5.2xlarge', 'count': '3'},
    ))

    return findings, events, resources, posture


def scenario_cloud_cryptominer(co: Company, now: datetime):
    """
    Stolen SSH key -> miner deployed. Fires ANOM_002, ANOM_006, ANOM_007.
    """
    findings, posture = _warning_findings(co, now)
    resources = [_make_resource(co)]
    actor_arn = f'arn:aws:iam::{co.aws_account_id}:user/{co.breach_actor}'
    e = lambda **kw: _make_event(co, now=now, **kw)

    events = []
    # SSH brute-force volume (>=3 failures from same source) -> ANOM_002
    for i, mins in enumerate((40, 38, 36, 34)):
        events.append(e(
            mins_ago=mins, service='iam', action='login',
            principal=co.breach_actor, principal_type='iam-user',
            status='failure', severity='high',
            resource_id=co.breach_actor, resource_type='iam-user',
            src_ip=ATTACKER_VPS_IP, user_agent='OpenSSH_8.9',
            error_code='InvalidUserCredentials',
            details={'eventName': 'ConsoleLogin', 'attempt': i + 1},
        ))

    # SG opened to allow miner pool egress (kept inbound for the rule)  -> ANOM_006
    events.append(e(
        mins_ago=30, service='ec2', action='sg_modify',
        principal=actor_arn, principal_type='iam-user',
        status='success', severity='high',
        resource_id='sg-0miner1234abcdef', resource_type='security-group',
        src_ip=ATTACKER_VPS_IP, user_agent='aws-cli/2.13.0',
        details={'eventName': 'AuthorizeSecurityGroupIngress',
                 'port': 4444, 'protocol': 'tcp', 'cidr': '0.0.0.0/0'},
        extra_msg={'port': '4444/tcp', 'cidr': '0.0.0.0/0'},
    ))

    # 60+ describe calls from compromised key in 1 hour  -> ANOM_007
    for i in range(60):
        events.append(e(
            mins_ago=28 - i * 0.4, service='ec2', action='other',
            principal=actor_arn, principal_type='iam-user',
            status='success', severity='low',
            resource_id=co.instance_id, resource_type='ec2-instance',
            src_ip=ATTACKER_VPS_IP, user_agent='aws-cli/2.13.0',
            details={'eventName': 'DescribeInstances'},
        ))

    # Miner instance launch
    events.append(e(
        mins_ago=2, service='ec2', action='create',
        principal=actor_arn, principal_type='iam-user',
        status='success', severity='high',
        resource_id=co.instance_id, resource_type='ec2-instance',
        src_ip=ATTACKER_VPS_IP, user_agent='aws-cli/2.13.0',
        details={'eventName': 'RunInstances',
                 'instance_type': 'c5.4xlarge', 'count': 2},
        extra_msg={'type': 'c5.4xlarge', 'count': '2'},
    ))
    return findings, events, resources, posture


def scenario_insider_data_exfil(co: Company, now: datetime):
    """
    Disgruntled employee mass-downloads PII after-hours.
    Fires ANOM_007 and ANOM_008.
    """
    findings, posture = _warning_findings(co, now)
    resources = [_make_resource(co)]
    insider_arn = f'arn:aws:iam::{co.aws_account_id}:user/{co.insider_actor}'

    today_2am = now.replace(hour=2, minute=15, second=0, microsecond=0)
    if today_2am > now:
        today_2am -= timedelta(days=1)

    e = lambda **kw: _make_event(co, now=now, **kw)

    events = [
        # Off-hours new IAM access key  -> ANOM_008-friendly (create)
        e(mins_ago=0, service='iam', action='create',
          principal=insider_arn, principal_type='iam-user',
          status='success', severity='medium',
          resource_id=f'{insider_arn}/key/AKIAIOSFODNN7EXAMPLE', resource_type='iam-access-key',
          src_ip=f'{co.subnet_prefix}88', user_agent='Boto3/1.26',
          details={'eventName': 'CreateAccessKey', 'hour_utc': 2,
                   'outside_business_hours': True},
          ts_override=today_2am,
          extra_msg={'note': 'after-hours'}),
    ]
    # 80 GetObject calls in <1h  -> ANOM_007
    for i in range(80):
        events.append(e(
            mins_ago=55 - i * 0.6, service='s3', action='describe',
            principal=insider_arn, principal_type='iam-user',
            status='success', severity='medium',
            resource_id=f'{co.data_bucket}/exports/{co.id}-export-{i:03d}.csv',
            resource_type='s3-object',
            src_ip=f'{co.subnet_prefix}88', user_agent='Boto3/1.26',
            details={'eventName': 'GetObject',
                     'bucket': co.data_bucket,
                     'key':    f'exports/{co.id}-export-{i:03d}.csv',
                     'bytes_transferred': 2_457_600},
            extra_msg={'bytes': '2.4MB'},
        ))
    return findings, events, resources, posture


def scenario_leaked_keys_supply_chain(co: Company, now: datetime):
    """
    Public-repo leaked AWS key abused to create a backdoor admin.
    Fires ANOM_004 (admin attach), ANOM_007 (call volume), ANOM_008 (off-hours create).
    """
    findings, posture = _warning_findings(co, now)
    resources = [_make_resource(co)]
    actor_arn = f'arn:aws:iam::{co.aws_account_id}:user/{co.breach_actor}'
    backdoor_arn = f'arn:aws:iam::{co.aws_account_id}:user/{co.id}-deploy-helper'

    today_4am = now.replace(hour=4, minute=10, second=0, microsecond=0)
    if today_4am > now:
        today_4am -= timedelta(days=1)

    e = lambda **kw: _make_event(co, now=now, **kw)

    events = [
        e(mins_ago=0, service='iam', action='create',
          principal=actor_arn, principal_type='iam-user',
          status='success', severity='medium',
          resource_id=backdoor_arn, resource_type='iam-user',
          src_ip=ATTACKER_VPS_IP, user_agent='aws-cli/2.13.0',
          target_principal=backdoor_arn,
          details={'eventName': 'CreateUser', 'hour_utc': 4,
                   'outside_business_hours': True},
          ts_override=today_4am),

        e(mins_ago=20, service='iam', action='attach',
          principal=actor_arn, principal_type='iam-user',
          status='success', severity='high',
          resource_id=backdoor_arn, resource_type='iam-user',
          src_ip=ATTACKER_VPS_IP, user_agent='aws-cli/2.13.0',
          target_principal=backdoor_arn,
          details={'eventName': 'AttachUserPolicy',
                   'policy_arn': 'arn:aws:iam::aws:policy/AdministratorAccess',
                   'policy_name': 'AdministratorAccess'},
          extra_msg={'policy': 'AdministratorAccess'}),
    ]
    # 55 enumeration calls -> ANOM_007
    for i in range(55):
        events.append(e(
            mins_ago=45 - i * 0.5, service='iam', action='other',
            principal=actor_arn, principal_type='iam-user',
            status='success', severity='low',
            resource_id='*', resource_type='iam',
            src_ip=ATTACKER_VPS_IP, user_agent='aws-cli/2.13.0',
            details={'eventName': 'ListAttachedUserPolicies'},
        ))
    return findings, events, resources, posture


def scenario_public_s3_scraped(co: Company, now: datetime):
    """
    Public bucket misconfig + scrape volume from a single IP.
    Fires ANOM_005 (4xx denials) and ANOM_007 (call volume).
    """
    findings, posture = _warning_findings(co, now)
    resources = [_make_resource(co)]
    scraper_arn = 'arn:aws:iam::anonymous:user/anonymous'
    e = lambda **kw: _make_event(co, now=now, **kw)

    events = []
    # 70 list calls
    for i in range(70):
        events.append(e(
            mins_ago=50 - i * 0.5, service='s3', action='other',
            principal=scraper_arn, principal_type='unknown',
            status='success', severity='low',
            resource_id=f'{co.data_bucket}/public/asset_{i:03d}.bin',
            resource_type='s3-object',
            src_ip='198.51.100.42', user_agent='curl/7.88.0',
            details={'eventName': 'GetObject',
                     'bucket': co.data_bucket,
                     'key':    f'public/asset_{i:03d}.bin'},
        ))
    # 6 access-denied probes for non-public keys -> ANOM_005
    for i in range(6):
        events.append(e(
            mins_ago=10 - i * 1.0, service='s3', action='access_denied',
            principal=scraper_arn, principal_type='unknown',
            status='failure', severity='medium',
            resource_id=f'{co.data_bucket}/private/secret_{i:02d}.json',
            resource_type='s3-object',
            src_ip='198.51.100.42', user_agent='curl/7.88.0',
            error_code='AccessDenied',
            details={'eventName': 'GetObject',
                     'bucket': co.data_bucket,
                     'key':    f'private/secret_{i:02d}.json'},
        ))
    return findings, events, resources, posture


def scenario_ransomware_staging(co: Company, now: datetime):
    """
    Lateral-movement preparation: privesc + KMS key disable + SG rule.
    Fires ANOM_001, ANOM_004, ANOM_006.
    """
    findings, posture = _breach_findings(co, now)
    resources = [_make_resource(co)]
    actor_arn = f'arn:aws:iam::{co.aws_account_id}:user/{co.breach_actor}'
    e = lambda **kw: _make_event(co, now=now, **kw)

    events = [
        # Root used briefly  -> ANOM_001
        e(mins_ago=40, service='iam', action='login',
          principal='root', principal_type='root',
          status='success', severity='critical',
          resource_id='root-account', resource_type='iam',
          src_ip=ATTACKER_VPS_IP, user_agent='Mozilla/5.0', mfa_used=False,
          details={'eventName': 'ConsoleLogin'}),
        # Admin attach  -> ANOM_004
        e(mins_ago=35, service='iam', action='attach',
          principal='root', principal_type='root',
          status='success', severity='high',
          resource_id=actor_arn, resource_type='iam-user',
          src_ip=ATTACKER_VPS_IP, user_agent='Mozilla/5.0',
          target_principal=actor_arn,
          details={'eventName': 'AttachUserPolicy',
                   'policy_name': 'AdministratorAccess'},
          extra_msg={'policy': 'AdministratorAccess'}),
        # KMS key disable (encryption pre-staging)
        e(mins_ago=22, service='kms', action='modify',
          principal=actor_arn, principal_type='iam-user',
          status='success', severity='high',
          resource_id=f'arn:aws:kms:{co.region}:{co.aws_account_id}:key/abc-123',
          resource_type='kms-key',
          src_ip=ATTACKER_VPS_IP, user_agent='aws-cli/2.13.0',
          details={'eventName': 'DisableKey'},
          extra_msg={'note': 'encryption-prep'}),
        # SG opened to RDP for lateral movement  -> ANOM_006
        e(mins_ago=14, service='ec2', action='sg_modify',
          principal=actor_arn, principal_type='iam-user',
          status='success', severity='high',
          resource_id='sg-0lateral567', resource_type='security-group',
          src_ip=ATTACKER_VPS_IP, user_agent='aws-cli/2.13.0',
          details={'eventName': 'AuthorizeSecurityGroupIngress',
                   'port': 3389, 'protocol': 'tcp', 'cidr': '0.0.0.0/0'},
          extra_msg={'port': '3389/tcp', 'cidr': '0.0.0.0/0'}),
    ]
    return findings, events, resources, posture


def scenario_mostly_clean_warnings(co: Company, now: datetime):
    """No incidents, just CSPM warnings + a handful of routine events."""
    findings, posture = _warning_findings(co, now)
    resources = [_make_resource(co)]
    e = lambda **kw: _make_event(co, now=now, **kw)
    user_arn = f'arn:aws:iam::{co.aws_account_id}:user/{co.insider_actor}'
    events = [
        e(mins_ago=20, service='ec2', action='other',
          principal=user_arn, principal_type='iam-user',
          status='success', severity='info',
          resource_id=co.instance_id, resource_type='ec2-instance',
          src_ip=f'{co.subnet_prefix}12', user_agent='aws-cli/2.13.0',
          details={'eventName': 'DescribeInstances'}),
        e(mins_ago=14, service='s3', action='other',
          principal=user_arn, principal_type='iam-user',
          status='success', severity='info',
          resource_id=co.data_bucket, resource_type='s3-bucket',
          src_ip=f'{co.subnet_prefix}12', user_agent='aws-cli/2.13.0',
          details={'eventName': 'ListBuckets'}),
    ]
    return findings, events, resources, posture


def scenario_clean_baseline(co: Company, now: datetime):
    """All-pass posture, almost no event noise."""
    findings, posture = _clean_findings(co, now)
    resources = [_make_resource(co)]
    return findings, [], resources, posture


SCENARIOS: Dict[str, Callable] = {
    'external_credential_compromise': scenario_external_credential_compromise,
    'cloud_cryptominer':              scenario_cloud_cryptominer,
    'insider_data_exfil':             scenario_insider_data_exfil,
    'leaked_keys_supply_chain':       scenario_leaked_keys_supply_chain,
    'public_s3_scraped':              scenario_public_s3_scraped,
    'ransomware_staging':             scenario_ransomware_staging,
    'mostly_clean_warnings':          scenario_mostly_clean_warnings,
    'clean_baseline':                 scenario_clean_baseline,
}


# ============================================================================
# ORCHESTRATOR
# ============================================================================

def _pick_portfolio() -> List[Tuple[Company, str]]:
    """
    Return an MSSP-style portfolio of 5-6 companies + scenario assignments.

    Always includes:
      • exactly one external_credential_compromise tenant on TechCorp
        (preserves the rich Velociraptor sim wired to DEMO_INSTANCE_ID).
      • at least one mid-attack tenant
      • at least one warnings-only tenant
      • at least one clean-baseline tenant
    The remaining slot(s) are randomised across the rest of the library.
    """
    techcorp = next(c for c in COMPANIES if c.id == 'techcorp')
    pool = [c for c in COMPANIES if c.id != 'techcorp']
    random.shuffle(pool)

    portfolio: List[Tuple[Company, str]] = [(techcorp, 'external_credential_compromise')]

    mid_attack_pool = [
        'cloud_cryptominer',
        'insider_data_exfil',
        'leaked_keys_supply_chain',
        'public_s3_scraped',
        'ransomware_staging',
    ]
    portfolio.append((pool.pop(), random.choice(mid_attack_pool)))
    portfolio.append((pool.pop(), 'mostly_clean_warnings'))
    portfolio.append((pool.pop(), 'clean_baseline'))

    # one more random scenario for variety (keeps total at >= 5)
    portfolio.append((pool.pop(), random.choice(mid_attack_pool + ['mostly_clean_warnings'])))

    # 50/50 add a 6th company for portfolio depth
    if random.random() < 0.5 and pool:
        portfolio.append((pool.pop(), random.choice(mid_attack_pool + ['mostly_clean_warnings', 'clean_baseline'])))

    return portfolio


def load_scenario() -> dict:
    """
    Build the multi-tenant demo portfolio, persist everything, run anomaly
    detection + auto-IR, and return a summary dict.
    """
    from backend.api.models import Assessment, ComplianceStatus
    from backend.connectors.aws.anomaly import AnomalyDetector
    from backend.connectors.aws.ir_trigger import auto_trigger_ir

    session = _db_session()
    now = _now_il()

    # Always start clean - wipes ALL demo accounts, not just techcorp.
    clear_demo_data(session)

    portfolio = _pick_portfolio()

    summary_companies: List[Dict] = []
    total_findings = 0
    total_events   = 0
    total_assets   = 0

    for company, scenario_name in portfolio:
        scenario_fn = SCENARIOS[scenario_name]
        findings, events, resources, posture = scenario_fn(company, now)

        # 1. Assessment row
        session.add(Assessment(
            id=company.assessment_id,
            environment='demo',
            account_id=company.aws_account_id,
            region=company.region,
            timestamp=now + timedelta(seconds=5),
            total_checks=posture['total_checks'],
            passed=posture['passed'],
            failed=posture['failed'],
            pass_rate=posture['pass_rate'],
            critical_count=posture['critical'],
            high_count=posture['high'],
            medium_count=posture['medium'],
            low_count=posture['low'],
        ))

        # 2. Findings
        for wrapped in findings:
            session.add(wrapped['finding'])

        # 3. Compliance frameworks (proportional to posture)
        passed = posture['passed']
        total  = posture['total_checks']
        ratio  = passed / total if total else 1.0
        for fw, ctrls in {'CIS': 28, 'GDPR': 12, 'HIPAA': 18, 'PCI-DSS': 22}.items():
            fw_passed = max(0, min(ctrls, int(round(ctrls * ratio))))
            session.add(ComplianceStatus(
                id=str(uuid.uuid4()),
                assessment_id=company.assessment_id,
                framework=fw,
                total_controls=ctrls,
                passed=fw_passed,
                failed=ctrls - fw_passed,
                compliance_percentage=round(fw_passed / ctrls * 100, 1),
            ))

        # 4. Resources
        for wrapped in resources:
            session.add(wrapped['resource'])

        # 5. Log events
        for ev in events:
            session.add(ev)

        total_findings += sum(1 for w in findings if w['finding'].status == 'FAIL')
        total_events   += len(events)
        total_assets   += len(resources)

        summary_companies.append({
            'company':    company.name,
            'industry':   company.industry,
            'tenant_id':  company.id,
            'aws_account_id': company.aws_account_id,
            'region':     company.region,
            'scenario':   scenario_name,
            'findings_failed': sum(1 for w in findings if w['finding'].status == 'FAIL'),
            'event_count':     len(events),
            'pass_rate':       posture['pass_rate'],
        })

    session.commit()

    # 6. Anomaly detection + auto-IR
    detector   = AnomalyDetector(session=session)
    new_alerts = detector.run_all()
    triggered  = auto_trigger_ir(detector._new_alerts, session)
    session.commit()
    session.close()

    return {
        'scenario':              'C.I.R.A Multi-Tenant SOC Portfolio',
        'companies':             summary_companies,
        'company_count':         len(summary_companies),
        'findings_created':      total_findings,
        'log_events_created':    total_events,
        'assets_loaded':         total_assets,
        'anomalies_detected':    new_alerts,
        'ir_incidents_triggered': len(triggered),
    }
