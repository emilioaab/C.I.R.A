# C.I.R.A - First-Time User Guide

**C.I.R.A** (Cloud Incident Response & Analysis) is a security operations platform that connects AWS cloud posture scanning, log analysis, anomaly detection, and forensic incident response in one dashboard.

---

## 1. Starting the System

From the project root, run:

```bash
./start.sh
```

This kills any previous instances, starts the Velociraptor DFIR server and the Flask API in the background, then exits. Both services run as daemons - you don't need to keep a terminal open.

Open the dashboard at:

```
http://localhost:5000
```

To stop everything:

```bash
./start.sh --stop
```

---

## 2. The Interface

The left sidebar has five pages and two status indicators at the bottom.

**Pages** (click to navigate):
- **Dashboard** - live overview of the environment's health
- **Logs** - raw CloudTrail, VPC Flow, and CloudWatch events
- **Findings** - CSPM security check results, grouped by rule
- **Anomalies** - behavioral detection alerts, with 8-rule mini-map
- **IR** - Velociraptor incident response: deploy agents, run hunts, view forensic results

**Sidebar status dots** (bottom-left):
- **AWS** - green if credentials in `.env` are valid and reachable
- **Velociraptor** - green if the DFIR server is running on `https://127.0.0.1:8889`

---

## 3. Two Modes of Operation

### Real AWS Mode (default)
Uses the credentials in `.env` to scan your actual AWS account. The three action buttons on the Dashboard header trigger this:

| Button | What it does | How long it takes |
|---|---|---|
| **Run Scan** | Runs all CSPM checks against your AWS account (IAM, S3, EC2, RDS, CloudTrail, VPC) | ~60-70 seconds |
| **Collect Logs** | Pulls CloudTrail, VPC Flow Logs, and CloudWatch from the last 24 hours into the database | ~30-35 seconds |
| **Run Detection** | Runs all 8 anomaly rules against the collected logs - instantly creates alerts for matches | < 5 seconds |

### Demo Mode
No AWS connection required. Loads a fully scripted breach scenario directly into the local database.

Click **"Load Attack Demo"** on the Dashboard header. It takes about 2 seconds and populates every page with a coherent attack story (described in section 4).

Click **"Clear Demo"** to remove the scenario data and return to real AWS data.

---

## 4. The Demo Scenario - TechCorp Solutions

The demo simulates a real credential-compromise and data-exfiltration attack against a fictional company, **TechCorp Solutions**, on AWS account `123456789012 / us-east-1`. It creates:

- **12 FAIL findings** across IAM, S3, EC2, RDS, CloudTrail
- **66 log events** covering a 9-phase attack timeline
- **8 anomaly alerts** - one per detection rule
- **5 IR incidents** auto-triggered on instance `techcorp-prod-web-01` (`i-0abcdef123456789a`)

**Attack sequence (timestamps are relative to when you load the demo):**

| Phase | Time | Event |
|---|---|---|
| 1 | T-58 to T-53 min | 3 failed root login attempts from `185.220.101.47` |
| 2 | T-50 min | Root account login **succeeds** - Tor exit node confirmed |
| 3 | T-48 min | `StopLogging` called on CloudTrail `management-trail` - audit evasion |
| 4 | T-45 min | `AdministratorAccess` policy attached to user `backup-svc` |
| 5 | T-42 min | Security group `sg-0abc…` opens port 22 to `0.0.0.0/0` |
| 6 | 03:00 UTC | New IAM user `s3-backup-automation` created off-hours |
| 7 | T-35 to T-15 min | 52 S3 `GetObject` calls on `techcorp-customer-data-2024` - data exfiltration |
| 8 | T-12 to T-3 min | 5 `AccessDenied` errors on `techcorp-prod-backups` - attacker probing |
| 9 | T-5 min | 3× `c5.2xlarge` EC2 launched - suspected cryptomining |

---

## 5. Walking Through Each Page

### Dashboard
Shows the current state of the environment at a glance:
- **Top stats**: total checks run, pass rate, and counts by severity (Critical / High / Medium / Low)
- **Compliance bars**: pass rate for CIS, GDPR, HIPAA, and PCI-DSS frameworks, calculated from the findings data
- **Four nav cards**: click any card to jump directly to that page with a count of current items

### Findings
CSPM results, grouped by **check** (not per-resource). One card per unique rule, even if that rule failed on multiple resources.

Each card shows:
- Severity badge (CRITICAL / HIGH / MEDIUM / LOW) and color-coded left border
- The AWS service (`iam`, `s3`, `ec2`, etc.) and number of affected resources
- A `FAIL` or `PASS` badge

Click **Info** to expand a card and see:
- Description of the misconfiguration and why it is dangerous
- Specific remediation steps
- Compliance frameworks affected (CIS, GDPR, HIPAA, PCI-DSS)
- Scrollable list of every affected resource ID

Use the **severity filter** dropdown and **search box** at the top to narrow results.

### Logs
A filterable event table. Each row is one CloudTrail / VPC Flow / CloudWatch event stored in the database.

Columns: timestamp, source, service, action, principal, resource, status, severity.

Filters available: severity level, service name, free-text search across message and resource.

High-severity log entries show a **Deploy Agent** button - clicking it pre-fills the IR form with that instance ID and message as the reason, and navigates you to the IR page.

### Anomalies
**Top section - Rule mini-map**: 8 tiles, one per detection rule. Each tile shows the rule name, number of alerts, and the highest severity seen. The border color indicates the worst alert level (red = critical, amber = high, green = clear). Click a tile to filter the alert list to only that rule. Click again to clear the filter.

**Rules:**
| ID | Name | Trigger condition |
|---|---|---|
| `ANOM_001` | Root Account Activity | Any successful or failed action by the root account |
| `ANOM_002` | Brute Force Login Attempt | 3+ failed logins by the same principal within 1 hour |
| `ANOM_003` | CloudTrail Logging Disabled | `StopLogging` event detected on any trail |
| `ANOM_004` | Admin Policy Attached | `AdministratorAccess` or equivalent policy attached to any user |
| `ANOM_005` | Access Denied Spike | 5+ `AccessDenied` errors by the same principal within 1 hour |
| `ANOM_006` | Security Group Open to Internet | Security group rule added allowing `0.0.0.0/0` ingress |
| `ANOM_007` | API Call Volume Spike | 50+ API calls by one principal within 1 hour |
| `ANOM_008` | IAM User Created Off-Hours | `CreateUser` action outside 07:00-20:00 UTC |

**Bottom section - Alert list**: one card per alert. Each card has a single action button based on current state:

| Alert state | Button shown | What it does |
|---|---|---|
| Open + Critical/High | **Investigate** (red) | Pre-fills the IR form and navigates to the IR page |
| Open + Medium/Low | **Acknowledge** | Moves alert to `acknowledged` state |
| Acknowledged | **Resolve** | Closes the alert |
| Resolved | *(none)* | - |

### IR (Incident Response)
**Top - Manual deployment form**: enter an EC2 Instance ID, select a hunt type, and provide a reason. Click **Deploy & Hunt** to:
1. Deploy a Velociraptor agent on the instance via AWS SSM
2. Immediately run a VQL forensic hunt
3. Create a new IR incident record in the database

If Velociraptor is offline or SSM is unavailable, the system falls back to simulation mode automatically - the incident is still created with realistic simulated forensic data.

**Hunt types:**
| Type | Collects |
|---|---|
| `quick` | Running processes, network connections, recent logins |
| `full` | Everything in quick + filesystem, memory, registry |
| `processes` | Running processes and loaded DLLs only |
| `network` | Active connections and listening ports only |

**Bottom - Incident list**: one card per IR incident. Columns: timestamp, instance ID, hunt type, status, reason.

Click **Results** on any incident to expand the forensic artifact panel:
- **Suspicious indicators** - red-highlighted summary of confirmed threats
- **Processes** - PID, name, user, full command line
- **Network connections** - local/remote address, state, PID, and a risk label
- **Recent logins** - user, source IP, timestamp

Click **Resolve** to close an incident.

---

## 6. Automatic Scheduling

The scheduler starts automatically with the API. No manual intervention needed after the first run.

| Job | Interval | Notes |
|---|---|---|
| CSPM scan | Every 24 hours | Scans the live AWS account for misconfigurations |
| Log collection | Every 24 hours | Pulls CloudTrail + VPC Flow + CloudWatch, then immediately runs anomaly detection |
| Auto IR | On every detection run | Any new CRITICAL or HIGH alert auto-deploys Velociraptor on the affected instance |

The scheduler's current state (last run, next run, status) is available at `/api/scheduler/status`.

Change intervals in `.env`:
```
SCAN_INTERVAL_HOURS=24
LOGS_INTERVAL_HOURS=24
SCHEDULER_STARTUP_DELAY=30   # seconds before first run on startup
```

Set `SCHEDULER_ENABLED=false` to disable background jobs entirely.

---

## 7. Recommended First-Run Flow (Demo)

1. `./start.sh` - start services
2. Open `http://localhost:5000`
3. Click **Load Attack Demo** - populates everything in ~2 seconds
4. **Dashboard** - read the overview stats and compliance scores
5. **Findings** - expand the CRITICAL cards, read the remediation steps
6. **Logs** - scroll the attack timeline, observe the 9 phases
7. **Anomalies** - check the mini-map (all 8 tiles should be lit), click a tile to filter
8. Click **Investigate** on any CRITICAL alert - navigates to IR with the form pre-filled
9. **IR** - click **Deploy & Hunt**, then click **Results** to see the forensic artifact panel
10. Click **Clear Demo** when done
