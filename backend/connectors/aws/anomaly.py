"""
C.I.R.A Anomaly Detection Engine

Runs rule-based detection against the log_events table already in the DB.
100% free-tier safe - no additional AWS API calls needed.

Rules implemented:
  ANOM_001 - Root account activity
  ANOM_002 - Brute-force login attempts (>3 failures / hour)
  ANOM_003 - CloudTrail logging disabled (StopLogging / DeleteTrail)
  ANOM_004 - Admin IAM policy attached
  ANOM_005 - Access-denied spike (>5 denials / hour per principal)
  ANOM_006 - Security group opened to internet (0.0.0.0/0)
  ANOM_007 - High API call volume (>50 calls / hour per principal)
  ANOM_008 - IAM user/role created outside business hours

Usage:
    from backend.connectors.aws.anomaly import AnomalyDetector
    detector = AnomalyDetector()
    new_alerts = detector.run_all()
    alerts     = detector.get_alerts()
"""

import os
import uuid
import logging
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
_IL = ZoneInfo('Asia/Jerusalem')
def _now_il(): return datetime.now(_IL)
from typing import List, Dict

from sqlalchemy import create_engine, func, desc
from sqlalchemy.orm import sessionmaker, Session
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)


def _get_default_session() -> Session:
    url = (
        f"postgresql://{os.getenv('DB_USER')}:{os.getenv('DB_PASSWORD')}"
        f"@{os.getenv('DB_HOST')}:{os.getenv('DB_PORT')}/{os.getenv('DB_NAME')}"
    )
    from backend.api.models import Base
    engine = create_engine(url)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def alert_to_dict(alert) -> Dict:
    return {
        'id':           alert.id,
        'rule_id':      alert.rule_id,
        'rule_name':    alert.rule_name,
        'severity':     alert.severity,
        'description':  alert.description,
        'evidence':     alert.evidence or {},
        'principal':    alert.principal,
        'resource_id':  alert.resource_id or '',
        'status':       alert.status,
        'detected_at':  alert.detected_at.isoformat() if alert.detected_at else None,
        'resolved_at':  alert.resolved_at.isoformat() if alert.resolved_at else None,
    }


# ============================================================================
# ANOMALY DETECTOR
# ============================================================================

class AnomalyDetector:
    """
    Detects anomalies by running rules against the log_events table.
    Deduplicates alerts so re-running doesn't create duplicate entries.
    """

    def __init__(self, session: Session = None):
        self.session = session or _get_default_session()
        self._new_alerts: list = []   # populated by run_all(), read by auto-IR trigger

    # Helpers

    def _already_alerted(self, rule_id: str, principal: str, hours: int = 24) -> bool:
        """Return True if an open/acknowledged alert for this rule+principal exists recently."""
        from backend.api.models import AnomalyAlert
        since = datetime.utcnow() - timedelta(hours=hours)
        exists = (
            self.session.query(AnomalyAlert)
            .filter(
                AnomalyAlert.rule_id == rule_id,
                AnomalyAlert.principal == principal,
                AnomalyAlert.status.in_(['open', 'acknowledged']),
                AnomalyAlert.detected_at >= since,
            )
            .first()
        )
        return exists is not None

    def _save_alert(
        self,
        rule_id: str,
        rule_name: str,
        severity: str,
        description: str,
        evidence: Dict,
        principal: str,
        resource_id: str = '',
    ):
        from backend.api.models import AnomalyAlert
        alert = AnomalyAlert(
            id=str(uuid.uuid4()),
            rule_id=rule_id,
            rule_name=rule_name,
            severity=severity,
            description=description,
            evidence=evidence,
            principal=principal,
            resource_id=resource_id,
            status='open',
            detected_at=_now_il(),
        )
        self.session.add(alert)
        self._new_alerts.append(alert)
        return alert

    # Orchestrator

    def run_all(self) -> int:
        """
        Run every detection rule, persist new alerts, return count of new alerts.
        Safe to call repeatedly - deduplication prevents duplicates.
        """
        self._new_alerts = []   # reset for this run
        rules = [
            self._rule_root_usage,
            self._rule_failed_logins,
            self._rule_cloudtrail_disabled,
            self._rule_iam_admin_attach,
            self._rule_access_denied_spike,
            self._rule_sg_opened,
            self._rule_api_call_spike,
            self._rule_iam_created_off_hours,
        ]

        total_new = 0
        for rule in rules:
            try:
                n = rule()
                if n:
                    logger.info(f"[Anomaly] {rule.__name__}: {n} new alert(s)")
                total_new += n
            except Exception as e:
                logger.error(f"[Anomaly] Rule {rule.__name__} error: {e}")

        if total_new > 0:
            self.session.commit()
            logger.info(f"[Anomaly] {total_new} new alert(s) saved to DB")

        return total_new

    # Rules

    def _rule_root_usage(self) -> int:
        """
        ANOM_001 - Root account activity.
        Root should never be used for day-to-day operations.
        Free tier: queries log_events table only.
        """
        from backend.api.models import LogEvent
        since = datetime.utcnow() - timedelta(hours=24)

        events = (
            self.session.query(LogEvent)
            .filter(
                LogEvent.timestamp >= since,
                LogEvent.principal.ilike('%root%'),
            )
            .all()
        )

        count = 0
        for event in events:
            if self._already_alerted('ANOM_001', event.principal):
                continue
            self._save_alert(
                rule_id='ANOM_001',
                rule_name='Root Account Activity',
                severity='critical',
                description=f'Root account performed "{event.action}" on {event.service}.',
                evidence={
                    'triggering_event_ids': [event.id],
                    'action':         event.action,
                    'service':        event.service,
                    'timestamp':      event.timestamp.isoformat(),
                    'recommendation': 'Confirm this was an authorized break-glass action; if not, rotate root credentials and review the full session.',
                },
                principal=event.principal,
                resource_id=event.resource_id or '',
            )
            count += 1
        return count

    def _rule_failed_logins(self) -> int:
        """
        ANOM_002 - Multiple failed console login attempts (≥3 in last hour).
        Indicates brute-force or credential-stuffing.
        """
        from backend.api.models import LogEvent
        since = datetime.utcnow() - timedelta(hours=1)

        rows = (
            self.session.query(LogEvent.principal, func.count(LogEvent.id).label('cnt'))
            .filter(
                LogEvent.timestamp >= since,
                LogEvent.action == 'login',
                LogEvent.status == 'failure',
            )
            .group_by(LogEvent.principal)
            .having(func.count(LogEvent.id) >= 3)
            .all()
        )

        count = 0
        for principal, fail_count in rows:
            if self._already_alerted('ANOM_002', principal, hours=1):
                continue
            ev_ids = [r[0] for r in (
                self.session.query(LogEvent.id)
                .filter(LogEvent.timestamp >= since, LogEvent.action == 'login',
                        LogEvent.status == 'failure', LogEvent.principal == principal)
                .order_by(desc(LogEvent.timestamp)).limit(25).all()
            )]
            self._save_alert(
                rule_id='ANOM_002',
                rule_name='Brute Force Login Attempt',
                severity='high',
                description=f'{fail_count} failed console logins for "{principal}" within 1 hour.',
                evidence={
                    'triggering_event_ids': ev_ids,
                    'principal':      principal,
                    'failure_count':  fail_count,
                    'window':         '1 hour',
                    'recommendation': 'Check the source IPs; if external or unfamiliar, force a password reset and enforce MFA for this principal.',
                },
                principal=principal,
            )
            count += 1
        return count

    def _rule_cloudtrail_disabled(self) -> int:
        """
        ANOM_003 - CloudTrail logging stopped or trail deleted.
        A common first step attackers take to avoid leaving evidence.
        """
        from backend.api.models import LogEvent
        since = datetime.utcnow() - timedelta(hours=24)

        events = (
            self.session.query(LogEvent)
            .filter(
                LogEvent.timestamp >= since,
                LogEvent.service == 'cloudtrail',
            )
            .all()
        )

        count = 0
        for event in events:
            msg = event.message or ''
            if not any(kw in msg for kw in ('StopLogging', 'DeleteTrail', 'delete', 'stop')):
                if event.action not in ('delete', 'modify'):
                    continue
            if self._already_alerted('ANOM_003', event.principal):
                continue
            self._save_alert(
                rule_id='ANOM_003',
                rule_name='CloudTrail Logging Disabled',
                severity='critical',
                description=f'CloudTrail logging stopped or trail deleted by "{event.principal}".',
                evidence={
                    'triggering_event_ids': [event.id],
                    'action':         event.action,
                    'timestamp':      event.timestamp.isoformat(),
                    'recommendation': 'Re-enable the trail now; treat all activity since this event as unlogged and investigate the principal.',
                },
                principal=event.principal,
                resource_id=event.resource_id or '',
            )
            count += 1
        return count

    def _rule_iam_admin_attach(self) -> int:
        """
        ANOM_004 - Administrator-level IAM policy attached to a user or role.
        Grants full AWS access - should be rare and reviewed.
        """
        from backend.api.models import LogEvent
        since = datetime.utcnow() - timedelta(hours=24)

        events = (
            self.session.query(LogEvent)
            .filter(
                LogEvent.timestamp >= since,
                LogEvent.service == 'iam',
                LogEvent.action.in_(['attach', 'policy_change']),
                LogEvent.status == 'success',
            )
            .all()
        )

        count = 0
        for event in events:
            details_str = str(event.event_details or {}).lower()
            msg_lower   = (event.message or '').lower()
            if 'admin' not in details_str and 'admin' not in msg_lower:
                continue
            if self._already_alerted('ANOM_004', event.principal):
                continue
            self._save_alert(
                rule_id='ANOM_004',
                rule_name='Admin IAM Policy Attached',
                severity='high',
                description=(
                    f'Admin-level IAM policy attached to {event.resource_id or "a principal"} '
                    f'by "{event.principal}".'
                ),
                evidence={
                    'triggering_event_ids': [event.id],
                    'action':         event.action,
                    'resource':       event.resource_id,
                    'timestamp':      event.timestamp.isoformat(),
                    'recommendation': 'Verify the grant was approved; if not, detach the policy and review what the principal did since.',
                },
                principal=event.principal,
                resource_id=event.resource_id or '',
            )
            count += 1
        return count

    def _rule_access_denied_spike(self) -> int:
        """
        ANOM_005 - Access-denied spike (≥5 denials in 1 hour per principal).
        Indicates possible credential misuse or permission misconfiguration.
        """
        from backend.api.models import LogEvent
        since = datetime.utcnow() - timedelta(hours=1)

        rows = (
            self.session.query(LogEvent.principal, func.count(LogEvent.id).label('cnt'))
            .filter(
                LogEvent.timestamp >= since,
                LogEvent.action == 'access_denied',
            )
            .group_by(LogEvent.principal)
            .having(func.count(LogEvent.id) >= 5)
            .all()
        )

        count = 0
        for principal, deny_count in rows:
            if self._already_alerted('ANOM_005', principal, hours=1):
                continue
            ev_ids = [r[0] for r in (
                self.session.query(LogEvent.id)
                .filter(LogEvent.timestamp >= since, LogEvent.action == 'access_denied',
                        LogEvent.principal == principal)
                .order_by(desc(LogEvent.timestamp)).limit(25).all()
            )]
            self._save_alert(
                rule_id='ANOM_005',
                rule_name='Access Denied Spike',
                severity='medium',
                description=f'{deny_count} access-denied events for "{principal}" within 1 hour.',
                evidence={
                    'triggering_event_ids': ev_ids,
                    'principal':      principal,
                    'denial_count':   deny_count,
                    'window':         '1 hour',
                    'recommendation': 'Likely reconnaissance or a misconfigured role - check which APIs were denied and the source.',
                },
                principal=principal,
            )
            count += 1
        return count

    def _rule_sg_opened(self) -> int:
        """
        ANOM_006 - Security group modified to allow 0.0.0.0/0 (open to internet).
        Directly exposes resources to the public internet.
        """
        from backend.api.models import LogEvent
        since = datetime.utcnow() - timedelta(hours=24)

        events = (
            self.session.query(LogEvent)
            .filter(
                LogEvent.timestamp >= since,
                LogEvent.action == 'sg_modify',
                LogEvent.status == 'success',
            )
            .all()
        )

        count = 0
        for event in events:
            hit = (
                '0.0.0.0/0' in str(event.event_details or {}) or
                '0.0.0.0/0' in (event.message or '')
            )
            if not hit:
                continue
            if self._already_alerted('ANOM_006', event.principal):
                continue
            sg_label = f'Security group {event.resource_id}' if event.resource_id else 'A security group'
            self._save_alert(
                rule_id='ANOM_006',
                rule_name='Security Group Opened to Internet',
                severity='high',
                description=f'{sg_label} opened to 0.0.0.0/0 by "{event.principal}".',
                evidence={
                    'triggering_event_ids': [event.id],
                    'resource':       event.resource_id,
                    'timestamp':      event.timestamp.isoformat(),
                    'recommendation': 'Restrict the rule to known CIDRs; check what is attached to this SG and whether it was reached from the internet.',
                },
                principal=event.principal,
                resource_id=event.resource_id or '',
            )
            count += 1
        return count

    def _rule_api_call_spike(self) -> int:
        """
        ANOM_007 - Unusually high API call volume (≥50 calls / hour per principal).
        Could indicate automated scanning, data enumeration, or exfiltration prep.
        """
        from backend.api.models import LogEvent
        since = datetime.utcnow() - timedelta(hours=1)

        rows = (
            self.session.query(LogEvent.principal, func.count(LogEvent.id).label('cnt'))
            .filter(LogEvent.timestamp >= since)
            .group_by(LogEvent.principal)
            .having(func.count(LogEvent.id) >= 50)
            .all()
        )

        count = 0
        for principal, call_count in rows:
            if self._already_alerted('ANOM_007', principal, hours=1):
                continue
            ev_ids = [r[0] for r in (
                self.session.query(LogEvent.id)
                .filter(LogEvent.timestamp >= since, LogEvent.principal == principal)
                .order_by(desc(LogEvent.timestamp)).limit(25).all()
            )]
            self._save_alert(
                rule_id='ANOM_007',
                rule_name='Abnormal API Call Volume',
                severity='medium',
                description=f'{call_count} API calls from "{principal}" within 1 hour.',
                evidence={
                    'triggering_event_ids': ev_ids,
                    'principal':      principal,
                    'call_count':     call_count,
                    'window':         '1 hour',
                    'recommendation': 'Tell automation apart from enumeration/exfil - review which services and resources were touched.',
                },
                principal=principal,
            )
            count += 1
        return count

    def _rule_iam_created_off_hours(self) -> int:
        """
        ANOM_008 - IAM user or role created outside business hours (before 07:00 or after 20:00 UTC).
        After-hours provisioning is an indicator of unauthorized access.
        """
        from backend.api.models import LogEvent
        since = datetime.utcnow() - timedelta(hours=24)

        events = (
            self.session.query(LogEvent)
            .filter(
                LogEvent.timestamp >= since,
                LogEvent.service == 'iam',
                LogEvent.action == 'create',
                LogEvent.status == 'success',
            )
            .all()
        )

        count = 0
        for event in events:
            hour = event.timestamp.hour
            if 7 <= hour <= 20:          # inside business hours - not suspicious
                continue
            if self._already_alerted('ANOM_008', event.principal):
                continue
            self._save_alert(
                rule_id='ANOM_008',
                rule_name='IAM Resource Created Off-Hours',
                severity='medium',
                description=(
                    f'IAM {event.resource_type or "resource"} created at '
                    f'{event.timestamp.strftime("%H:%M UTC")} (off-hours) by "{event.principal}".'
                ),
                evidence={
                    'triggering_event_ids': [event.id],
                    'action':         event.action,
                    'resource':       event.resource_id,
                    'hour_utc':       hour,
                    'timestamp':      event.timestamp.isoformat(),
                    'recommendation': 'Confirm with the owning team; off-hours provisioning often follows credential compromise.',
                },
                principal=event.principal,
                resource_id=event.resource_id or '',
            )
            count += 1
        return count

    # Query helpers

    def get_alerts(self, status: str = 'open', limit: int = 50) -> List[Dict]:
        """Return anomaly alerts, newest first."""
        from backend.api.models import AnomalyAlert
        q = self.session.query(AnomalyAlert)
        if status != 'all':
            q = q.filter(AnomalyAlert.status == status)
        alerts = q.order_by(desc(AnomalyAlert.detected_at)).limit(limit).all()
        return [alert_to_dict(a) for a in alerts]

    def get_summary(self) -> Dict:
        """Return count of open alerts grouped by severity."""
        from backend.api.models import AnomalyAlert
        rows = (
            self.session.query(AnomalyAlert.severity, func.count(AnomalyAlert.id))
            .filter(AnomalyAlert.status == 'open')
            .group_by(AnomalyAlert.severity)
            .all()
        )
        total = self.session.query(AnomalyAlert).filter(AnomalyAlert.status == 'open').count()
        by_severity = {sev: cnt for sev, cnt in rows}
        return {
            'total_open': total,
            'critical': by_severity.get('critical', 0),
            'high':     by_severity.get('high', 0),
            'medium':   by_severity.get('medium', 0),
            'low':      by_severity.get('low', 0),
        }

    def acknowledge_alert(self, alert_id: str) -> bool:
        from backend.api.models import AnomalyAlert
        alert = self.session.query(AnomalyAlert).filter_by(id=alert_id).first()
        if not alert:
            return False
        alert.status = 'acknowledged'
        self.session.commit()
        return True

    def resolve_alert(self, alert_id: str) -> bool:
        from backend.api.models import AnomalyAlert
        alert = self.session.query(AnomalyAlert).filter_by(id=alert_id).first()
        if not alert:
            return False
        alert.status = 'resolved'
        alert.resolved_at = _now_il()
        self.session.commit()
        return True


# ============================================================================
# CLI ENTRY POINT
# ============================================================================

if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    print("\n" + "=" * 60)
    print("C.I.R.A Anomaly Detection - Running all rules")
    print("=" * 60)

    detector = AnomalyDetector()
    new_count = detector.run_all()
    summary   = detector.get_summary()

    print(f"\nNew alerts this run : {new_count}")
    print(f"Total open alerts   : {summary['total_open']}")
    print(f"  Critical : {summary['critical']}")
    print(f"  High     : {summary['high']}")
    print(f"  Medium   : {summary['medium']}")
    print(f"  Low      : {summary['low']}")

    if summary['total_open'] > 0:
        print("\nOpen Alerts:")
        for alert in detector.get_alerts(status='open', limit=20):
            print(f"  [{alert['severity'].upper():8s}] {alert['rule_id']} - {alert['rule_name']}")
            print(f"             Principal : {alert['principal']}")
            print(f"             Detected  : {alert['detected_at']}")
    print("=" * 60 + "\n")
