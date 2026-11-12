# C.I.R.A - Poster Content (English) - Extended Edition

> Final Project - Shamoon College of Engineering (SCE), Beer Sheva
> In collaboration with the National Cyber Directorate of Israel
> Team: Diana Yakimov & Emil Abdumalikov | Supervisor: Ms. Alona Kutsyy
> Field: Software Engineering / Cloud Security

This document contains far more text than will fit on the poster - pick and trim the
sections you want. Each block is written so it can stand alone.

---

## 1. Project Title & Identity

**C.I.R.A - Cloud Incident Response Analyzer**

A unified cloud security platform for AWS that connects posture scanning, log analysis,
behavioural anomaly detection, and automated forensic incident response into one
self-running pipeline and one dashboard.

Taglines (pick one):
- "From misconfiguration to forensic evidence - one automated pipeline."
- "Where CSPM ends, incident response begins - automatically."
- "See the cloud. Catch the breach. Collect the proof."

---

## 2. Abstract (header version - ~120 words)

Cloud breaches unfold in minutes: stolen credentials, disabled logging, privilege
escalation, data exfiltration. Yet the tools defenders use are split in two - posture
scanners (CSPM) that only describe what is misconfigured, and forensic tools (DFIR) that
only act when a human launches them. Between them sits a slow, manual hand-off where
attackers win. C.I.R.A removes that gap. It continuously scans an AWS account for
misconfigurations, collects and normalizes activity logs from CloudTrail, VPC Flow Logs
and CloudWatch, runs an eight-rule behavioural anomaly engine over them, and - the moment
a critical threat is confirmed - automatically deploys a Velociraptor forensic agent to
the affected machine and collects evidence. The whole loop runs on a schedule, with no
human in the middle, and surfaces everything in a single web dashboard.

---

## 3. The Problem (background panel)

Modern cloud security has three painful gaps:

1. **Posture without action.** CSPM tools (and AWS's own Security Hub) tell you "this S3
   bucket is public" or "root has no MFA" - but they don't watch what's happening *right now*,
   and they never respond to a live attack.

2. **Response without context, and never automatic.** DFIR / EDR tools (like Velociraptor)
   can pull processes, network connections, memory and disk artifacts from a host - but only
   after a human SOC analyst decides something is worth investigating and manually launches
   the collection. In the cloud, instances are ephemeral; by the time someone reacts, the
   evidence (and the instance) may be gone.

3. **A manual hand-off in the middle.** Findings live in one tool, logs in another, alerts in
   a third, forensics in a fourth. Correlating them and deciding "this finding + these log
   events = a real incident, go collect evidence on instance i-0abc..." is slow, error-prone,
   and exactly where breaches escalate from "alert" to "headline".

**C.I.R.A's thesis:** posture, detection, and response should be a single automated control
loop - not four disconnected products and a human running between them.

---

## 4. System Architecture

```
                              AWS Account
   ┌──────────────┐
   │  CloudTrail  │──┐
   │  VPC Flow    │──┼──►  Log Collector  ──►  PostgreSQL Database  ◄────┐
   │  CloudWatch  │──┘          │                      │                 │
   └──────────────┘             │              Anomaly Detector          │
                                │                (8 rules, local)       │
   ┌──────────────┐             │                      │                 │
   │ IAM EC2 S3   │──► CSPM Scanner ──► Findings + Compliance mapping     │
   │ RDS VPC ELB  │                                    │                 │
   └──────────────┘                          Auto-IR Trigger Engine      │
                                                       │                 │
                                          Velociraptor (DFIR) ──► forensic artifacts
                                                       │                 │
                                              Flask REST API (port 5000) ─┘
                                                       │
                                          Single-page Web Dashboard (browser)
```

**Pipeline in one line:**
`Scan  →  Collect  →  Normalize  →  Detect  →  Auto-trigger IR  →  Collect forensic artifacts  →  Visualize`

A background **scheduler** drives the loop continuously; the dashboard and REST API expose it.

---

## 5. The Four Pillars (main content blocks)

### Pillar 1 — Cloud Security Posture Management (CSPM)

C.I.R.A connects to the live AWS account (via boto3, read-only IAM permissions) and runs a
battery of misconfiguration checks across the services attackers care about most: **IAM,
EC2 & Security Groups, S3, RDS, VPC, CloudTrail, CloudWatch, ELB**.

Each check produces a structured *finding*: a unique check ID, a title, the affected service,
a severity (CRITICAL / HIGH / MEDIUM / LOW / INFO), a PASS/FAIL status, the affected resource
ID(s), a human-readable description of *why it's dangerous*, concrete *remediation steps*, and
a list of compliance frameworks it maps to.

| Check ID | Check | Service | Severity |
|---|---|---|---|
| AWS_IAM_001 | Root account MFA disabled | IAM | CRITICAL |
| AWS_IAM_002 | User MFA disabled | IAM | HIGH |
| AWS_IAM_003 | Overly permissive IAM policy (wildcard actions) | IAM | HIGH |
| AWS_IAM_004 | Access key older than 90 days | IAM | MEDIUM |
| AWS_EC2_001 | Security group allows unrestricted SSH (0.0.0.0/0:22) | EC2 / SG | CRITICAL |
| AWS_VPC_001 | Default security group in use | VPC | LOW |
| AWS_VPC_002 | VPC Flow Logs disabled | VPC | MEDIUM |
| AWS_S3_001 | S3 bucket public / public-access not blocked | S3 | CRITICAL |
| AWS_RDS_001 | RDS instance storage encryption disabled | RDS | HIGH |
| AWS_CT_001 | CloudTrail not enabled / not multi-region | CloudTrail | CRITICAL |
| AWS_LOG_001 | CloudWatch log groups missing for key services | CloudWatch | MEDIUM |

**Compliance mapping.** Every finding is automatically tagged with the frameworks it affects -
**CIS AWS Foundations Benchmark, GDPR, HIPAA, PCI-DSS** - and the dashboard rolls these up into
per-framework pass-rate bars, so a viewer instantly sees "we're 78% CIS-compliant, 64% PCI-DSS".

**Resource inventory.** The same scan also catalogues the account's resources - EC2 instances,
S3 buckets, RDS databases, IAM roles, load balancers - with state and metadata, so findings are
always tied to real assets.

---

### Pillar 2 — Multi-Source Log Collection & Normalization

Detection is only as good as the data underneath it. C.I.R.A pulls activity logs from several
AWS sources and normalizes every event into **one unified schema**, so a single anomaly rule can
reason across CloudTrail, network flows and application logs without caring where each came from.

| Source | Cost | What it gives you |
|---|---|---|
| **CloudTrail** | Free | Every API call: who, what, when, from where, success/fail. Uses the `LookupEvents` API - no trail or S3 bucket setup required. |
| **VPC Flow Logs** | Free* | Network connections (accepted/rejected, ports, bytes). Reads existing CloudWatch log groups (*storage costs apply). |
| **CloudWatch Logs** | Free | Application logs from Lambda, ECS, RDS, EKS - useful for app-layer signals. |
| **GuardDuty** | Trial | Optional - AWS's own threat findings, off by default (30-day free trial). |

**The normalized log record** carries: `timestamp · source · service · action · principal ·
resource · status · severity · source_ip · raw_event`. Off-cloud, in the database, this becomes
a uniform stream the anomaly engine, the dashboard log viewer, and the IR trigger all read from.

Design choices worth showing: **stays in the AWS Free Tier** wherever possible (no trail
provisioning, no extra storage), **idempotent collection** (re-running doesn't duplicate events),
and **time-windowed** (default: last 24 hours per run).

---

### Pillar 3 — Behavioural Anomaly Detection Engine

Eight detection rules run **locally** against the collected logs - zero additional AWS cost, no
external service. The engine de-duplicates alerts (won't re-fire the same rule for the same
principal within a window) and writes each alert to the database with full context.

| ID | Rule | Trigger condition | Severity | Why it matters |
|---|---|---|---|---|
| ANOM_001 | Root Account Activity | Any action (success or failure) performed by the AWS root account | CRITICAL | Root should never be used day-to-day; any use is a red flag |
| ANOM_002 | Brute-Force Login | 3 or more failed console/API logins by the same principal within 1 hour | HIGH | Classic credential-guessing / password-spray pattern |
| ANOM_003 | CloudTrail Logging Disabled | `StopLogging` or `DeleteTrail` event observed | CRITICAL | First thing an attacker does after getting in - blind the defenders |
| ANOM_004 | Admin Policy Attached | `AttachUserPolicy` / `AttachRolePolicy` granting `AdministratorAccess` or wildcard `*:*` | HIGH | Privilege escalation - a low-priv account becoming god |
| ANOM_005 | Access-Denied Spike | 5 or more `AccessDenied` errors by the same principal within 1 hour | MEDIUM | Attacker mapping what they can/can't touch (recon) |
| ANOM_006 | Security Group Opened to Internet | An ingress rule added allowing `0.0.0.0/0` | HIGH | Exposing SSH/RDP/databases to the whole internet |
| ANOM_007 | API-Call Volume Spike | 50 or more API calls by one principal within 1 hour | MEDIUM | Automated enumeration / mass data access |
| ANOM_008 | IAM User Created Off-Hours | `CreateUser` / `CreateRole` outside 07:00–20:00 UTC | MEDIUM | Backdoor accounts are usually created when nobody's watching |

**Alert lifecycle.** Every alert moves through a workflow visible in the dashboard:
`Open → Acknowledged → Resolved`. Critical/High alerts get an **Investigate** action that jumps
straight to incident response with the form pre-filled. The Anomalies page also shows an
**8-tile mini-map** - one tile per rule, colour-coded by the worst alert seen - so a viewer
grasps the account's threat state in a single glance.

---

### Pillar 4 — Automated Incident Response (DFIR with Velociraptor)

This is the pillar that closes the loop. When the anomaly engine raises a **Critical or High**
alert tied to an EC2 instance, the **Auto-IR Trigger Engine** acts without waiting for a human:

1. **Deploy** a Velociraptor forensic agent onto the affected instance via **AWS SSM**
   (Systems Manager) - no pre-installed agent, no SSH needed.
2. **Hunt** - run a **VQL** (Velociraptor Query Language) collection to pull artifacts.
3. **Record** - create an IR incident in the database, linked back to the alert and the finding.
4. **Surface** - show the forensic artifacts in the dashboard's IR panel.

| Hunt type | Collects |
|---|---|
| `quick` | Running processes, active network connections, recent logins |
| `full` | Everything in `quick` + filesystem listing, memory, registry |
| `processes` | Running processes and loaded DLLs only |
| `network` | Active connections and listening ports only |

**Forensic results panel** (per incident): a red **suspicious-indicators** summary, a
**processes** table (PID / name / user / full command line), a **network-connections** table
(local & remote address, state, owning PID, risk label), and a **recent-logins** list (user,
source IP, timestamp).

**Always demoable - simulation fallback.** If Velociraptor or SSM isn't reachable, C.I.R.A
automatically drops into **simulation mode**: the incident is still created, with realistic
synthetic forensic data, so the workflow can be shown end-to-end offline (and graded without an
AWS account).

---

## 6. Automation — the Scheduler (it runs itself)

C.I.R.A is built to run unattended. A background scheduler starts together with the API:

| Job | Default interval | What it does |
|---|---|---|
| **CSPM Scan** | every 24 h | Re-scans the AWS account for misconfigurations, refreshes findings & compliance |
| **Log Collection** | every 1 h | Pulls CloudTrail + VPC Flow + CloudWatch into the database |
| **Anomaly Detection** | after every log run | Runs all 8 rules; **auto-triggers IR** on any new Critical/High alert |

All intervals are configurable in `.env` (`SCAN_INTERVAL_HOURS`, `LOGS_INTERVAL_HOURS`,
`SCHEDULER_STARTUP_DELAY`); set `SCHEDULER_ENABLED=false` to turn it off. Live scheduler state
(last run / next run / status per job) is exposed at `GET /api/scheduler/status` and shown in
the dashboard. There are also manual trigger buttons - **Run Scan**, **Collect Logs**,
**Run Detection** - for on-demand use.

---

## 7. The Dashboard (single-page web UI)

A clean, single-page browser dashboard (vanilla JS + Chart.js) is the human window into everything:

| Section | What it shows |
|---|---|
| **Overview** | Total checks, pass rate, severity breakdown (Critical/High/Medium/Low), compliance bars, quick-nav cards |
| **Findings** | Every CSPM check grouped by rule; expand for description, remediation steps, affected frameworks, and the list of affected resources; severity filter + search |
| **Resources** | Inventory of EC2 / S3 / RDS / IAM / ELB with state and metadata |
| **Anomalies** | The 8-rule mini-map + the alert list with acknowledge / resolve / investigate actions and per-rule filtering |
| **Activity Logs** | Filterable table of CloudTrail + VPC Flow + CloudWatch events (timestamp, source, service, action, principal, resource, status, severity); high-severity rows have a "Deploy Agent" shortcut |
| **IR Incidents** | Manual deploy form (instance ID + hunt type + reason) + the incident list + expandable forensic artifact panels per incident |
| **Compliance** | CIS / GDPR / HIPAA / PCI-DSS progress bars, computed from the findings |

Plus a built-in **Demo Mode** ("Load Attack Demo") that injects a complete scripted breach in
~2 seconds - no AWS account required - so the whole platform can be shown live, anywhere.

---

## 8. Demo Scenario — "TechCorp Solutions" breach

To exercise the entire pipeline end-to-end, C.I.R.A ships with a coherent **9-phase
credential-compromise & data-exfiltration attack** against a fictional company, *TechCorp
Solutions* (AWS account `123456789012`, region `us-east-1`):

| Phase | Time | Event |
|---|---|---|
| 1 | T-58 → T-53 min | 3 failed **root** login attempts from `185.220.101.47` (a known Tor exit node) |
| 2 | T-50 min | Root login **succeeds** |
| 3 | T-48 min | `StopLogging` called on CloudTrail `management-trail` — audit evasion |
| 4 | T-45 min | `AdministratorAccess` policy attached to service user `backup-svc` — privilege escalation |
| 5 | T-42 min | Security group `sg-0abc…` opens port 22 to `0.0.0.0/0` |
| 6 | 03:00 UTC | New IAM user `s3-backup-automation` created off-hours — backdoor account |
| 7 | T-35 → T-15 min | 52 × S3 `GetObject` calls on `techcorp-customer-data-2024` — **data exfiltration** |
| 8 | T-12 → T-3 min | 5 × `AccessDenied` on `techcorp-prod-backups` — attacker probing permissions |
| 9 | T-5 min | 3 × `c5.2xlarge` EC2 instances launched — suspected cryptomining |

Loading the demo creates: **12 FAIL findings** (across IAM/S3/EC2/RDS/CloudTrail), **66 log
events** spanning the timeline, **8 anomaly alerts** (one per rule - the mini-map lights up
fully), and **5 auto-triggered IR incidents** on instance `i-0abcdef123456789a` - all linked
together so a viewer can walk from a single finding to the forensic evidence.

---

## 9. Tech Stack & Engineering

| Layer | Technology |
|---|---|
| Language | Python 3.12 |
| Web framework / API | Flask + Flask-CORS — REST API on port 5000, optional API-key auth on all `/api/*` routes |
| Database | PostgreSQL + SQLAlchemy ORM (tests run on SQLite in-memory — no AWS or Postgres needed) |
| AWS integration | boto3 — IAM, EC2, S3, RDS, CloudTrail, CloudWatch Logs, VPC, SSM |
| DFIR engine | Velociraptor — VQL hunts deployed via AWS SSM, with automatic simulation fallback |
| Scheduling | Custom lightweight background scheduler (configurable intervals, status endpoint) |
| Frontend | Vanilla JavaScript + Chart.js — single-page dashboard, light/dark friendly |
| Testing | pytest — 200+ unit tests |
| Config | 12-factor style `.env` + per-environment files (`prod.env`, `test.env`) |
| Codebase | ~13,500 lines of Python + a single-page dashboard |

**Quality / engineering rigour:**
- **200+ pytest unit tests** covering the CSPM scanner, all 8 anomaly rules, log-schema
  normalization, log collectors, the IR trigger engine, the Velociraptor forensics layer, the
  scheduler, and every API endpoint — runnable with zero cloud credentials.
- **Modular connectors** — each AWS service is its own module; adding a new check or a new log
  source is a localized change.
- **Graceful degradation** — Velociraptor, SSM and GuardDuty each have a simulation/fallback path.
- **Cost-aware by design** — detection and analysis run locally; cloud calls stay in the Free Tier.
- **Reproducible demo** — the scripted scenario means the system behaves identically every run.

---

## 10. What Makes C.I.R.A Different (the "why this matters" panel)

- **It's the bridge nobody built.** Commercial tools do CSPM *or* DFIR. C.I.R.A makes findings →
  detection → live forensic collection a *single automated loop*, with no human in the middle.
- **Detection across heterogeneous data.** One normalized log schema lets a single rule reason
  over API calls, network flows and app logs together.
- **Compliance is first-class.** Every finding is mapped to CIS / GDPR / HIPAA / PCI-DSS
  automatically — useful for auditors, not just engineers.
- **Built for the real world's constraints.** Free-tier-friendly, runs unattended, degrades
  gracefully, and is fully testable offline.
- **National relevance.** Developed in collaboration with the National Cyber Directorate of
  Israel — aimed at the practical needs of cloud-defending SOC teams.

---

## 11. Results / Measurable Outcomes (numbers panel — table like the K-Fold one in the example)

| Metric | Value |
|---|---|
| AWS services covered by CSPM checks | 7 (IAM, EC2/SG, S3, RDS, VPC, CloudTrail, CloudWatch) |
| Distinct misconfiguration checks | 11+ |
| Compliance frameworks mapped | 4 (CIS, GDPR, HIPAA, PCI-DSS) |
| Log sources normalized into one schema | 4 (CloudTrail, VPC Flow, CloudWatch, GuardDuty) |
| Behavioural anomaly rules | 8 |
| Velociraptor hunt types | 4 (quick / full / processes / network) |
| Automated end-to-end latency (Critical alert → forensic artifacts) | seconds (vs. minutes–hours manually) |
| Typical CSPM scan time | ~60–70 s |
| Typical log-collection run | ~30–35 s |
| Anomaly detection run | < 5 s |
| Unit tests (pytest) | 200+ |
| Demo scenario assets generated | 12 findings · 66 log events · 8 alerts · 5 IR incidents |

*(Adjust the latency/timing figures to whatever you measured on your demo machine.)*

---

## 12. Conclusions (closing panel)

C.I.R.A delivers what cloud defenders have been doing by hand: an automated bridge from cloud
security *posture* to cloud security *response*. By chaining continuous CSPM scanning,
multi-source log normalization, an eight-rule behavioural anomaly engine, and Velociraptor-driven
forensic collection into one self-running pipeline — all surfaced in a single dashboard — it
turns scattered, disconnected cloud signals into actionable, evidence-backed incidents, and
collapses the gap between *detection* and *forensic response* from manual minutes-to-hours down
to seconds. The platform is modular, cost-aware, fully testable offline, ships with a built-in
attack demo, and was built in collaboration with the National Cyber Directorate of Israel,
making it a practical foundation for real-world cloud security operations.

---

## 13. Future Work (optional small panel)

- More CSPM checks (KMS key rotation, public AMIs/snapshots, Lambda over-permissioning, GuardDuty findings ingestion).
- ML-assisted anomaly scoring on top of the rule engine (baseline per-principal behaviour).
- Multi-account / AWS Organizations support and cross-region aggregation.
- Additional forensic targets (containers/EKS pods, RDS, serverless) and richer VQL artifact packs.
- Notification integrations (Slack / email / PagerDuty) and a SOAR-style playbook editor.

---
---

# AI Graphics Prompts (for the poster infographic / hero artwork)

Paste into Midjourney / DALL·E / Adobe Firefly / etc. Four variants — use as many as you like.

### Variant A — Hero emblem / logo icon (like the NetSpect shield)
```
A modern cybersecurity emblem for a project called "C.I.R.A — Cloud Incident Response
Analyzer". Centerpiece: a hexagonal shield built from glowing circuit-board traces, with a
stylized cloud shape integrated into the shield face and a subtle radar-sweep / magnifying-lens
motif over it suggesting forensic analysis. Palette: deep navy background, electric cyan and
teal highlights, a single warm orange accent dot signalling "alert/incident". Clean, professional,
high-tech, vector style with soft inner glow, flat lighting, isolated on a dark gradient or
transparent background. Poster centerpiece. No text.
```

### Variant B — Pipeline / flow infographic (great for the architecture block)
```
A clean horizontal infographic of a cloud-security automation pipeline. Left-to-right flow of
six connected stages, each a rounded-rectangle node with a simple line icon and a glowing arrow
between them: (1) an AWS cloud icon — "Scan", (2) stacked log documents — "Collect", (3) a funnel
merging streams — "Normalize", (4) a radar/pulse with an exclamation mark — "Detect", (5) a small
robot/agent deploying onto a server — "Auto-Respond", (6) a magnifying glass over a fingerprint —
"Forensic Evidence". Below the flow: a database cylinder feeding a browser-window dashboard mockup
with small charts. Style: flat modern tech infographic, deep navy and white, cyan/teal accent
gradients, thin clean strokes, generous negative space, light isometric feel. Crisp, poster
quality, no photographic elements.
```

### Variant C — Abstract background texture for the whole poster
```
An abstract high-tech background for a cybersecurity poster: dark navy gradient with faint
geometric circuit lines, a few translucent cloud silhouettes, a subtle constellation of network
nodes connected by thin glowing lines, scattered hexagon outlines, soft cyan and teal light bloom
in two corners, and one warm orange focal node representing an "incident". Minimal and elegant —
not busy — with the center kept clear for text. 4K, clean vector aesthetic.
```

### Variant D — Set of spot icons (generate individually, transparent background)
```
Set of consistent minimal line icons, electric-cyan strokes on transparent background, uniform
stroke width, flat modern style:
1) a cloud with a shield — "Posture Scan (CSPM)"
2) stacked documents passing through a funnel — "Log Normalization"
3) a radar sweep with an exclamation pulse — "Anomaly Detection"
4) a magnifying glass over a microchip/fingerprint — "Forensic Response (DFIR)"
5) a gear/clock combo — "Automated Scheduler"
6) a browser window with small charts — "Dashboard"
```

**Suggested poster palette:** primary `#0A1F3C` (deep navy) · secondary `#12B5C9` (cyan-teal) ·
support `#1E3A5F` (mid blue) · accent `#F39C12` (alert orange) · text `#FFFFFF` and `#C7D2DC`.
**Fonts:** geometric sans (Montserrat / Poppins) for headings; humanist sans (Inter / Source Sans)
for body. **Layout tip:** mirror the example poster — top banner with logos + title + team; two
side columns of content blocks; a central hero image (Variant A); a results/numbers table low on
the right (section 11); a conclusions strip along the bottom (section 12).
