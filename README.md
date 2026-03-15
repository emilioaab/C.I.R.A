# C.I.R.A — Cloud Incident Response Analyzer

> Cloud security monitoring and automated incident response for AWS environments.
> Bridges the gap between CSPM (static posture management) and IR (dynamic response).

**Final Project — Shamoon College of Engineering (SCE), Beer Sheva**
In collaboration with the **National Cyber Directorate of Israel**

**Team:** Diana Yakimov · Emil Abdumelikov
**Supervisor:** Alona Kutsyy

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        AWS Account                              │
│   CloudTrail ──┐                                                │
│   VPC Flow  ──►│  Log Collector  ──► PostgreSQL DB              │
│   CloudWatch ──┘        │                   │                   │
│                         │            Anomaly Detector           │
│   IAM / EC2 / S3 ──► CSPM Scanner ──► Findings / Compliance     │
│                                            │                    │
│                              Velociraptor ◄─── IR Engine        │
└─────────────────────────────────────────────────────────────────┘
                              │
                    Flask REST API  (port 5000)
                              │
                    Dashboard  (browser)
```

---

## Phases

### Phase 1 — AWS Security Assessment (CSPM)
Scans the AWS account for security misconfigurations:

| Check | Service | Severity |
|-------|---------|----------|
| Root MFA disabled | IAM | CRITICAL |
| User MFA disabled | IAM | HIGH |
| Overly permissive policies | IAM | HIGH |
| Access key age >90 days | IAM | MEDIUM |
| Unrestricted SSH (0.0.0.0/0) | EC2/SG | CRITICAL |
| VPC Flow Logs disabled | VPC | MEDIUM |
| S3 public access not blocked | S3 | CRITICAL |
| RDS encryption disabled | RDS | HIGH |
| CloudTrail not enabled | CloudTrail | CRITICAL |
| CloudWatch logs missing | CloudWatch | MEDIUM |

Findings are mapped to compliance frameworks: **CIS, GDPR, HIPAA, PCI-DSS**.

### Phase 2 — Log Collection & Normalization
Collects and normalizes logs from multiple sources into a unified schema:

| Source | Free Tier | Notes |
|--------|-----------|-------|
| CloudTrail | ✓ Free | Uses `lookup_events` API — no trail setup needed |
| VPC Flow Logs | ✓ Free* | Reads existing CloudWatch groups — *storage costs apply |
| CloudWatch Logs | ✓ Free | Lambda, ECS, RDS, EKS application logs |
| GuardDuty | ⚠ Trial | 30-day free trial — optional, off by default |

### Phase 3 — Incident Response (Velociraptor)
When a critical finding is detected, deploy a forensic agent and collect artifacts:

1. `POST /api/ir/deploy/<instance_id>` — deploy Velociraptor via AWS SSM
2. `POST /api/ir/hunt/<instance_id>` — run VQL hunt (quick / full / network / processes)
3. `GET /api/ir/results/<instance_id>` — retrieve forensic artifacts

Operates in **simulation mode** when `VELOCIRAPTOR_URL` is not set — useful for demos.

### Anomaly Detection Engine
8 detection rules that run locally against the collected logs (zero extra AWS cost):

| Rule | Trigger | Severity |
|------|---------|----------|
| ANOM_001 | Root account activity | CRITICAL |
| ANOM_002 | ≥3 failed logins / hour | HIGH |
| ANOM_003 | CloudTrail stopped or deleted | CRITICAL |
| ANOM_004 | Admin IAM policy attached | HIGH |
| ANOM_005 | ≥5 access denials / hour | MEDIUM |
| ANOM_006 | Security group opened to 0.0.0.0/0 | HIGH |
| ANOM_007 | ≥50 API calls from one principal / hour | MEDIUM |
| ANOM_008 | IAM resource created outside 07:00–20:00 UTC | MEDIUM |

---

## Requirements

- Python 3.12+
- PostgreSQL 14+
- AWS account with IAM permissions (see below)
- Ubuntu / Linux environment

### Required AWS IAM Permissions
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "iam:List*", "iam:Get*",
      "ec2:Describe*",
      "s3:GetBucketPublicAccessBlock", "s3:ListAllMyBuckets",
      "rds:Describe*",
      "cloudtrail:Describe*", "cloudtrail:Get*", "cloudtrail:LookupEvents",
      "logs:Describe*", "logs:FilterLogEvents",
      "sts:GetCallerIdentity",
      "guardduty:List*", "guardduty:Get*"
    ],
    "Resource": "*"
  }]
}
```

---

## Installation

```bash
# 1. Clone the repo
git clone https://github.com/emilioaab/C.I.R.A.git
cd C.I.R.A

# 2. Create virtual environment
python3 -m venv venv
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment
cp environments/prod.env .env
# Edit .env and fill in AWS credentials + DB connection
```

### `.env` variables
```env
# AWS
AWS_ACCESS_KEY_ID=your-key
AWS_SECRET_ACCESS_KEY=your-secret
AWS_REGION=us-east-1

# PostgreSQL
DB_HOST=localhost
DB_PORT=5432
DB_NAME=cira
DB_USER=postgres
DB_PASSWORD=your-password

# API Authentication (leave empty to disable)
CIRA_API_KEY=

# Velociraptor IR (optional — leave empty for simulation mode)
VELOCIRAPTOR_URL=
VELOCIRAPTOR_API_KEY=
```

---

## Usage

### 1. Initialize database
```bash
python backend/scripts/init_database.py
```

### 2. Run AWS security assessment
```bash
python aws_cspm_scanner.py
```

### 3. Collect logs
```bash
# CloudTrail only (free tier default)
python backend/connectors/aws/logs.py prod

# With CloudWatch application logs
# Set LOG_SOURCES=cloudtrail,cloudwatch in .env first
python backend/connectors/aws/logs.py prod
```

### 4. Run anomaly detection
```bash
python backend/connectors/aws/anomaly.py
```

### 5. Start the dashboard + API
```bash
python api.py
# Open http://localhost:5000
```

---

## Dashboard Sections

| Section | Description |
|---------|-------------|
| Overview | Stats, severity charts, top findings |
| Findings | All security checks with filter/search |
| Resources | EC2, S3, RDS, IAM, ELB inventory |
| IR Incidents | Phase 3 — deploy agents, run hunts, view artifacts |
| Anomalies | Detection alerts with acknowledge/resolve workflow |
| Activity Logs | CloudTrail + application logs |
| Compliance | CIS / GDPR / HIPAA / PCI-DSS progress |

### API Authentication
Set `CIRA_API_KEY` in `.env` to require an API key on all `/api/*` routes:
```bash
curl -H "X-API-Key: your-key" http://localhost:5000/api/findings
```
Leave it empty to disable auth (development mode).

---

## Running Tests

```bash
# Install test dependencies
pip install pytest

# Run all tests (uses SQLite in-memory — no AWS or PostgreSQL required)
pytest tests/ -v
```

Tests cover:
- Log schema normalization (`test_log_schema.py`)
- All 8 anomaly detection rules (`test_anomaly_rules.py`)
- Flask API endpoints (`test_api.py`)

---

## Project Structure

```
C.I.R.A/
├── api.py                          # Flask API + dashboard entry point
├── aws_cspm_scanner.py             # Phase 1: AWS security scanner
├── requirements.txt
├── environments/
│   ├── prod.env                    # Production config
│   └── test.env                    # Test/sandbox config
├── backend/
│   ├── api/
│   │   ├── models.py               # SQLAlchemy DB models
│   │   └── routes.py               # Phase 3 IR Blueprint
│   ├── connectors/aws/
│   │   ├── assessment.py           # Phase 1 assessment checks
│   │   ├── logs.py                 # Phase 2 log collectors
│   │   ├── log_schema.py           # Normalized log record schema
│   │   ├── log_config.py           # Log collection configuration
│   │   ├── anomaly.py              # Anomaly detection engine
│   │   └── forensics.py            # Phase 3 Velociraptor integration
│   └── scripts/
│       ├── init_database.py        # Create DB tables
│       ├── create_test_data.py     # Seed test data
│       └── check_data.py           # Inspect DB contents
├── frontend/
│   └── templates/dashboard.html   # Single-page dashboard
└── tests/
    ├── test_log_schema.py
    ├── test_anomaly_rules.py
    └── test_api.py
```

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Language | Python 3.12 |
| Web Framework | Flask + Flask-CORS |
| Database | PostgreSQL + SQLAlchemy |
| AWS SDK | boto3 |
| IR Tool | Velociraptor (DFIR) |
| Frontend | Vanilla JS + Chart.js |
| Tests | pytest |
