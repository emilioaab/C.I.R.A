"""
C.I.R.A Background Scheduler

Runs three jobs automatically in background threads:
  1. CSPM Scan       - every SCAN_INTERVAL_HOURS  (default: 24h)
  2. Log Collection  - every LOGS_INTERVAL_HOURS  (default: 1h)
  3. Anomaly + AutoIR - runs automatically after every log collection

All jobs are free-tier safe (no GuardDuty, no extra AWS charges).
Set SCHEDULER_ENABLED=false in .env to disable.

Configuration (.env):
  SCHEDULER_ENABLED=true          # set to false to turn off
  SCAN_INTERVAL_HOURS=24          # how often to run the CSPM scanner
  LOGS_INTERVAL_HOURS=1           # how often to collect logs + run anomaly detection
  SCHEDULER_STARTUP_DELAY=30      # seconds to wait before the first run (gives Flask time to start)
"""

import os
import logging
import threading
import time
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
_IL = ZoneInfo('Asia/Jerusalem')
def _now_il(): return datetime.now(_IL)

logger = logging.getLogger(__name__)


# ============================================================================
# STATE  (module-level, read by the /api/scheduler/status endpoint)
# ============================================================================

_state: dict = {
    "enabled": False,
    "scan": {
        "interval_hours": 24,
        "last_run":       None,   # ISO string
        "last_status":    None,   # "ok" | "error"
        "next_run":       None,   # ISO string
    },
    "logs": {
        "interval_hours": 1,
        "last_run":       None,
        "last_status":    None,
        "next_run":       None,
    },
}

_lock = threading.Lock()


def get_state() -> dict:
    """Return a copy of the current scheduler state (safe to serialise to JSON)."""
    with _lock:
        import copy
        return copy.deepcopy(_state)


# ============================================================================
# JOB IMPLEMENTATIONS
# ============================================================================

def _run_scan() -> bool:
    """Run the CSPM scanner and save results to DB. Returns True on success."""
    logger.info("[Scheduler] Starting CSPM scan…")
    try:
        from aws_cspm_scanner import AWSCSPMScanner
        env = os.getenv("CIRA_ENV", "prod")
        AWSCSPMScanner().scan_environment(env)
        logger.info("[Scheduler] CSPM scan complete.")
        return True
    except Exception as exc:
        logger.error(f"[Scheduler] CSPM scan failed: {exc}")
        return False


def _run_logs_and_detection() -> bool:
    """
    Collect logs, run anomaly detection, auto-trigger IR on new CRITICAL/HIGH alerts.
    Returns True on success.
    """
    logger.info("[Scheduler] Starting log collection…")
    try:
        from backend.connectors.aws.logs import LogCollector
        collector = LogCollector()
        records = collector.collect_all()
        saved = collector.save_to_db(records)
        logger.info(f"[Scheduler] Log collection complete - {saved} record(s) saved.")
    except Exception as exc:
        logger.error(f"[Scheduler] Log collection failed: {exc}")
        return False

    logger.info("[Scheduler] Running anomaly detection…")
    try:
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from backend.api.models import Base
        from backend.connectors.aws.anomaly import AnomalyDetector
        from backend.connectors.aws.ir_trigger import auto_trigger_ir

        db_url = (
            f"postgresql://{os.getenv('DB_USER')}:{os.getenv('DB_PASSWORD')}"
            f"@{os.getenv('DB_HOST')}:{os.getenv('DB_PORT')}/{os.getenv('DB_NAME')}"
        )
        engine = create_engine(db_url)
        Base.metadata.create_all(engine)
        session = sessionmaker(bind=engine)()

        detector = AnomalyDetector(session=session)
        new_count = detector.run_all()
        logger.info(f"[Scheduler] Anomaly detection complete - {new_count} new alert(s).")

        triggered = auto_trigger_ir(detector._new_alerts, session)
        if triggered:
            for t in triggered:
                logger.info(
                    f"[Scheduler] Auto IR: incident {t['incident_id']} "
                    f"on {t['instance_id']} ({t['hunt_type']} hunt)"
                )

        session.close()
        return True
    except Exception as exc:
        logger.error(f"[Scheduler] Anomaly detection failed: {exc}")
        return False


# ============================================================================
# SCHEDULER LOOPS
# ============================================================================

def _scan_loop(interval_seconds: int, startup_delay: int):
    """Background thread: runs CSPM scan every interval_seconds."""
    time.sleep(startup_delay)
    while True:
        now = _now_il()
        next_run = now + timedelta(seconds=interval_seconds)
        with _lock:
            _state["scan"]["next_run"] = next_run.isoformat()

        success = _run_scan()

        with _lock:
            _state["scan"]["last_run"]    = _now_il().isoformat()
            _state["scan"]["last_status"] = "ok" if success else "error"

        time.sleep(interval_seconds)


def _logs_loop(interval_seconds: int, startup_delay: int):
    """Background thread: runs log collection + anomaly detection every interval_seconds."""
    # Stagger slightly from scan loop so they don't compete on startup
    time.sleep(startup_delay + 10)
    while True:
        now = _now_il()
        next_run = now + timedelta(seconds=interval_seconds)
        with _lock:
            _state["logs"]["next_run"] = next_run.isoformat()

        success = _run_logs_and_detection()

        with _lock:
            _state["logs"]["last_run"]    = _now_il().isoformat()
            _state["logs"]["last_status"] = "ok" if success else "error"

        time.sleep(interval_seconds)


# ============================================================================
# PUBLIC API
# ============================================================================

def start(app=None):
    """
    Start the background scheduler threads.
    Safe to call multiple times - subsequent calls are no-ops.
    Call from api.py after the Flask app is created.
    """
    if not os.getenv("SCHEDULER_ENABLED", "true").strip().lower() in ("1", "true", "yes"):
        logger.info("[Scheduler] Disabled via SCHEDULER_ENABLED env var.")
        return

    with _lock:
        if _state["enabled"]:
            return   # already running
        _state["enabled"] = True

    scan_hours    = int(os.getenv("SCAN_INTERVAL_HOURS", "24"))
    logs_hours    = int(os.getenv("LOGS_INTERVAL_HOURS", "1"))
    startup_delay = int(os.getenv("SCHEDULER_STARTUP_DELAY", "30"))

    with _lock:
        _state["scan"]["interval_hours"] = scan_hours
        _state["logs"]["interval_hours"] = logs_hours

    scan_secs = scan_hours * 3600
    logs_secs = logs_hours * 3600

    t_scan = threading.Thread(
        target=_scan_loop,
        args=(scan_secs, startup_delay),
        daemon=True,
        name="cira-scan-scheduler",
    )
    t_logs = threading.Thread(
        target=_logs_loop,
        args=(logs_secs, startup_delay),
        daemon=True,
        name="cira-logs-scheduler",
    )

    t_scan.start()
    t_logs.start()

    logger.info(
        f"[Scheduler] Started - scan every {scan_hours}h, "
        f"logs+detection every {logs_hours}h, "
        f"first run in {startup_delay}s."
    )
