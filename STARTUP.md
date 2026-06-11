# C.I.R.A - Startup Guide

## Quickstart (recommended)

```bash
cd /home/ubuntu/projects/C.I.R.A
./start.sh
```

This kills any existing instances first, then starts both Velociraptor and the API in the background. Safe to run any time - including when they're already running.

```bash
./start.sh --stop   # stop everything
```

---

## Manual startup (if needed)

**Terminal 1 - Velociraptor**
```bash
/home/ubuntu/velociraptor --config /home/ubuntu/server.config.yaml frontend
```

**Terminal 2 - C.I.R.A API**
```bash
cd /home/ubuntu/projects/C.I.R.A
source venv/bin/activate
python api.py
```

> If you get "Address already in use", the process is still running from a previous session.  
> Run `./start.sh` instead - it handles this automatically.

---

## Open the Dashboard

```
http://localhost:5000
```

---

## Sidebar Status Indicators

| Dot colour | Meaning |
|---|---|
| Green | Connected and running |
| Yellow | Not configured (Velociraptor needs VELOCIRAPTOR_URL set) |
| Grey | Disabled |

---

## Automatic Scheduling

The scheduler starts automatically with the API. It runs:

| Job | Interval | What it does |
|---|---|---|
| CSPM Scan | Every 24 hours | Scans your AWS environment for misconfigurations |
| Log Collection | Every 1 hour | Pulls CloudTrail + VPC Flow + CloudWatch logs |
| Anomaly Detection | After every log run | Runs 8 detection rules, auto-triggers IR on Critical/High |

To change intervals, edit `.env`:

```env
SCAN_INTERVAL_HOURS=24
LOGS_INTERVAL_HOURS=1
SCHEDULER_STARTUP_DELAY=30
```

---

## Environment Variables (.env)

```env
# AWS
AWS_ACCESS_KEY_ID=...
AWS_SECRET_ACCESS_KEY=...
AWS_REGION=us-east-1
AWS_ACCOUNT_ID=...

# Database
DB_HOST=localhost
DB_PORT=5432
DB_NAME=cira_db
DB_USER=cira_user
DB_PASSWORD=...

# API
API_PORT=5000
CIRA_ENV=prod

# Velociraptor
VELOCIRAPTOR_URL=https://127.0.0.1:8889
VELOCIRAPTOR_USER=cira
VELOCIRAPTOR_PASSWORD=...

# Scheduler
SCHEDULER_ENABLED=true
SCAN_INTERVAL_HOURS=24
LOGS_INTERVAL_HOURS=1
SCHEDULER_STARTUP_DELAY=30
```

---

## Velociraptor User

The `cira` user was created with:

```bash
/home/ubuntu/velociraptor --config /home/ubuntu/server.config.yaml user add cira --role administrator
```

To access the Velociraptor GUI directly:
```
https://localhost:8889
```

---

## First Run

After starting both processes, trigger an initial scan manually from the dashboard header buttons:

1. **Run Scan** - populates Findings and Overview stats
2. **Collect Logs** - populates the Log Viewer
3. **Run Detection** - runs anomaly rules against collected logs

After the first run the scheduler takes over automatically.

---

## Stopping Everything

```bash
pkill -f "python3 api.py"
pkill -f velociraptor
```
