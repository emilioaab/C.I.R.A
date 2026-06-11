"""
C.I.R.A Auto IR Trigger

Connects the anomaly detection engine to the Velociraptor IR system.
When a CRITICAL or HIGH alert is created, this module automatically:
  1. Identifies the affected EC2 instance (from resource_id, evidence, or DB)
  2. Deploys a Velociraptor agent via SSM
  3. Runs a forensic hunt (full for CRITICAL, quick for HIGH)
  4. Marks the alert with ir_auto_triggered so it won't fire twice

Integration point:
  Called from api.py run_anomaly_detection() after detector.run_all()
"""

import re
import logging
from datetime import datetime
from zoneinfo import ZoneInfo
_IL = ZoneInfo('Asia/Jerusalem')
def _now_il(): return datetime.now(_IL)
from typing import List, Optional

logger = logging.getLogger(__name__)

# EC2 instance IDs look like i-0abc1234567890def (8 or 17 hex chars after i-)
_EC2_ID_RE = re.compile(r'^i-[0-9a-f]{8,17}$', re.IGNORECASE)


def _is_ec2_id(value: str) -> bool:
    return bool(_EC2_ID_RE.match(value or ''))


def _find_target_instance(alert, session) -> Optional[str]:
    """
    Try to resolve a target EC2 instance ID for this alert.

    Strategy (in order):
      1. alert.resource_id is already an EC2 instance ID
      2. evidence dict contains an 'instance_id' or 'resource' key that is an EC2 ID
      3. alert.resource_id is a security-group ID, look up attached running instances
      4. Fallback: first running EC2 in the resources table
    """
    # 1. resource_id directly
    if _is_ec2_id(alert.resource_id):
        return alert.resource_id

    # 2. evidence fields
    evidence = alert.evidence or {}
    for key in ('instance_id', 'resource', 'resource_id'):
        val = str(evidence.get(key, ''))
        if _is_ec2_id(val):
            return val

    # 3. security-group to EC2 lookup via AWS API
    sg_id = (alert.resource_id or '').strip()
    if sg_id.startswith('sg-'):
        try:
            import boto3, os
            ec2 = boto3.client('ec2', region_name=os.getenv('AWS_REGION', 'us-east-1'))
            resp = ec2.describe_instances(Filters=[
                {'Name': 'instance.group-id',      'Values': [sg_id]},
                {'Name': 'instance-state-name',    'Values': ['running']},
            ])
            for reservation in resp.get('Reservations', []):
                for inst in reservation.get('Instances', []):
                    iid = inst.get('InstanceId', '')
                    if _is_ec2_id(iid):
                        logger.info(f"[AutoIR] Resolved SG {sg_id} to EC2 {iid}")
                        return iid
        except Exception as exc:
            logger.debug(f"[AutoIR] SG-to-EC2 lookup failed: {exc}")

    # 4. Fallback: any running EC2 in our resource inventory
    try:
        from backend.api.models import Resource
        rows = session.query(Resource).filter_by(resource_type='ec2').all()
        for row in rows:
            meta = row.resource_metadata or {}
            # metadata may have instance_id key, or the resource_id IS the instance ID
            iid = meta.get('instance_id') or meta.get('id') or row.resource_id or ''
            if _is_ec2_id(iid):
                logger.info(f"[AutoIR] Fallback: using DB EC2 {iid}")
                return iid
    except Exception as exc:
        logger.debug(f"[AutoIR] DB resource fallback failed: {exc}")

    return None


def auto_trigger_ir(new_alerts: list, session) -> List[dict]:
    """
    For every new CRITICAL or HIGH anomaly alert, deploy Velociraptor on the
    associated EC2 instance and run a forensic hunt automatically.

    Returns a list of dicts describing what was triggered, e.g.:
      [{'alert_id': '...', 'rule_id': 'ANOM_001', 'instance_id': 'i-xxx',
        'incident_id': 'abc12345', 'hunt_type': 'full'}]

    Alerts that cannot be mapped to an EC2 instance are skipped (logged at INFO).
    Already-triggered alerts (evidence['ir_auto_triggered'] == True) are skipped.
    """
    if not new_alerts:
        return []

    from backend.connectors.aws.forensics import VelociraptorIntegration
    velo = VelociraptorIntegration()
    triggered = []

    for alert in new_alerts:
        severity = (alert.severity or '').lower()
        if severity not in ('critical', 'high'):
            continue

        # idempotency guard
        if (alert.evidence or {}).get('ir_auto_triggered'):
            continue

        instance_id = _find_target_instance(alert, session)
        if not instance_id:
            logger.info(
                f"[AutoIR] {alert.rule_id} ({severity}): no EC2 target found - skipping auto IR"
            )
            continue

        hunt_type = 'full' if severity == 'critical' else 'quick'
        reason = (
            f"Auto IR triggered by {alert.rule_id} ({alert.rule_name}): "
            f"{alert.description[:120]}"
        )

        logger.info(
            f"[AutoIR] {alert.rule_id} deploying Velociraptor on {instance_id} "
            f"(hunt: {hunt_type})"
        )

        try:
            deploy = velo.deploy_agent(instance_id, finding_id=alert.rule_id, reason=reason)
            if not deploy.get('success'):
                logger.error(
                    f"[AutoIR] deploy_agent failed for {instance_id}: {deploy.get('error')}"
                )
                continue

            incident_id = deploy['incident_id']
            velo.run_hunt(instance_id, hunt_type=hunt_type)

            # Stamp the alert so we never re-trigger it
            evidence = dict(alert.evidence or {})
            evidence.update({
                'ir_auto_triggered': True,
                'ir_instance_id':    instance_id,
                'ir_incident_id':    incident_id,
                'ir_hunt_type':      hunt_type,
                'ir_triggered_at':   _now_il().isoformat(),
            })
            alert.evidence = evidence
            session.add(alert)

            triggered.append({
                'alert_id':    alert.id,
                'rule_id':     alert.rule_id,
                'severity':    severity,
                'instance_id': instance_id,
                'incident_id': incident_id,
                'hunt_type':   hunt_type,
            })
            logger.info(
                f"[AutoIR] Incident {incident_id} created on {instance_id} "
                f"for alert {alert.rule_id}"
            )

        except Exception as exc:
            logger.error(f"[AutoIR] Unexpected error for {alert.rule_id}: {exc}")

    if triggered:
        try:
            session.commit()
        except Exception as exc:
            logger.error(f"[AutoIR] Commit failed: {exc}")

    return triggered
