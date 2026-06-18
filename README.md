# security-platform-integrations

Python integrations that connect enterprise security tools to Datadog for unified device health monitoring, log restriction auditing, and vulnerability management.

## Overview

This repo contains four independently deployable modules:

| Module | What it does |
|---|---|
| `security_host_metrics/` | Polls CrowdStrike, Cisco Umbrella, Kandji, and VMware AirWatch APIs; normalizes device health into Datadog gauge metrics |
| `datadog_monitoring/` | Detects changes to Datadog log restriction queries and fires Jira tickets on any unauthorized modification |
| `vulnerability_management/` | Syncs Tenable Nessus vulnerability findings into Jira, tracks open/closed lifecycle |
| `mdm_integrations/` | Standalone Kandji API client and Kandji→Datadog log pipeline; Umbrella fleet analysis with Excel export |
| `threat_intel/` | ThreatFox IOC queries, web log attack detection (SQLi), netflow analysis, and CIDR network scanning |

---

## security_host_metrics

A metrics pipeline that aggregates device health across four security platforms and emits three standardized Datadog gauges per device:

| Metric | Description |
|---|---|
| `security.device.status` | Normalized health: 0=healthy, 1=degrading, 2=warning, 3=critical, 4=unknown |
| `security.device.flakiness` | Composite reliability score 0.0–1.0 based on compliance factors |
| `security.device.days_since_checkin` | Days since last agent contact |

### Architecture

```
main.py
├── crowdstrike_module.py  →  CrowdStrike Falcon API (OAuth2, paginated device fetch)
├── crowdstrike_metrics.py →  Status: days since last_seen + device state
├── umbrella_module.py     →  Cisco Umbrella API (OAuth2, paginated roaming computers)
├── umbrella_metrics.py    →  Status: sync time + encryption status
├── kandji_module.py       →  Kandji MDM API (bearer token, paginated device info)
├── kandji_metrics.py      →  Status: MDM enabled + agent installed + check-in age
├── airwatch_module.py     →  VMware AirWatch UEM API (OAuth2, device search)
├── airwatch_metrics.py    →  Status: compliance + enrollment + check-in age
├── base_metrics.py        →  Shared Datadog metric submission (BaseDeviceMetrics)
└── helpers/
    ├── rate_limiter.py    →  Thread-safe sliding-window rate limiter
    └── datadog_logger.py  →  Reusable Datadog log intake client
```

### Setup

```bash
pip install -r requirements.txt
cp .env.example .env
# Fill in all values in .env
python security_host_metrics/main.py
```

### Required environment variables

See `.env.example` for the full list. Key variables:

| Variable | Description |
|---|---|
| `DATADOG_API_KEY` | Datadog API key with metrics write scope |
| `CROWDSTRIKE_CLIENT_ID` / `CROWDSTRIKE_CLIENT_SECRET` | Falcon OAuth2 credentials |
| `UMBRELLA_API_KEY` / `UMBRELLA_API_SECRET` | Umbrella management API key pair |
| `KANDJI_SUBDOMAIN` / `KANDJI_API_TOKEN` | Kandji tenant subdomain and bearer token |
| `AIRWATCH_CLIENT_ID` / `AIRWATCH_CLIENT_SECRET` | AirWatch OAuth2 credentials |
| `AIRWATCH_TOKEN_URL` / `AIRWATCH_URL` | AirWatch token endpoint and base URL |

---

## datadog_monitoring

Monitors Datadog log restriction queries for unauthorized changes. On each run it diffs current state against a local state file and emits a Datadog event + optional Jira ticket for any addition, removal, query modification, or role change.

```
datadog_monitoring/
├── datadog_monitor.py   # Core monitor — RestrictionMonitor class
├── datadog_logger.py    # Reusable Datadog log intake wrapper
└── jira_service.py      # Creates Jira tickets for detected changes
```

### Usage

```python
import os
from datadog_monitor import RestrictionMonitor

monitor = RestrictionMonitor(
    api_key=os.environ["DATADOG_API_KEY"],
    app_key=os.environ["DATADOG_APP_KEY"],
    security_role="Your Security Team Role",
    critical_sources=frozenset({"crowdstrike", "cisco-duo"}),
)
previous = monitor.load_previous_state()
current = monitor.get_restriction_state()
changes = monitor.analyze_changes(previous, current)
monitor.send_to_datadog(changes)
monitor.save_current_state(current)
```

### Required environment variables

| Variable | Description |
|---|---|
| `DATADOG_API_KEY` | Datadog API key |
| `DATADOG_APP_KEY` | Datadog application key (needed for log config APIs) |
| `JIRA_BASE_URL` | Jira instance URL |
| `JIRA_USERNAME` | Atlassian account email |
| `JIRA_API_KEY` | Jira API token |
| `JIRA_PROJECT_KEY` | Jira project key for ticket creation |

---

## vulnerability_management

Bidirectional sync between Tenable Nessus and Jira. Creates tickets for new findings, updates existing tickets, and comments on closed tickets when a vulnerability is no longer detected.

```
vulnerability_management/
├── jira_nessus_sync.py      # Main sync script
└── nessus_agent_deploy.sh   # Installs and links Nessus Agent; assigns to regional group
```

### Usage

```bash
# Run the sync
export JIRA_BASE_URL=https://your-org.atlassian.net
export JIRA_USERNAME=you@example.com
export JIRA_API_KEY=...
export TENABLE_ACCESS_KEY=...
export TENABLE_SECRET_KEY=...
export NESSUS_FOLDER_ID=214
python vulnerability_management/jira_nessus_sync.py

# Deploy Nessus Agent (run as root)
sudo TENABLE_LINKING_KEY=<key> NESSUS_AGENT_PKG=NessusAgent-10.6.1.pkg \
    ./vulnerability_management/nessus_agent_deploy.sh
```

---

## mdm_integrations

Standalone scripts for Kandji and Cisco Umbrella fleet operations.

| Script | Description |
|---|---|
| `kandji_client.py` | Full-featured Kandji API client with retry logic, rate-limit handling, and pagination |
| `kandji_datadog_pipeline.py` | Polls Kandji device data every 60 seconds and ships to Datadog log intake |
| `umbrella_analysis.py` | Fetches all Umbrella roaming computers, breaks down by status/OS/sync window, exports to Excel |

### Usage

```bash
# Kandji client
export KANDJI_SUBDOMAIN=yourcompany
export KANDJI_API_TOKEN=...
python mdm_integrations/kandji_client.py

# Umbrella fleet analysis
export UMBRELLA_API_KEY=...
export UMBRELLA_API_SECRET=...
python mdm_integrations/umbrella_analysis.py
# Outputs: umbrella_summary.xlsx
```

---

---

## threat_intel

Lightweight utilities for threat intelligence queries and log-based attack detection.

| Script | Description |
|---|---|
| `threatfox_iocs.py` | Queries [ThreatFox](https://threatfox.abuse.ch) for recent IOCs by day range |
| `log_analysis.py` | Detects SQLi signatures in web logs; finds the most active source IP in netflow logs |
| `network_scanner.py` | Threaded ICMP ping scanner — discovers active hosts in a CIDR range |

### Usage

```bash
# Fetch IOCs from the last 7 days
python threat_intel/threatfox_iocs.py 7

# Scan a web log for SQLi patterns
python threat_intel/log_analysis.py sqli /path/to/access.log

# Find the most active IP in a netflow log
python threat_intel/log_analysis.py netflow /path/to/net_flow.log

# Discover active hosts in a subnet
python threat_intel/network_scanner.py 192.168.1.0/24
```

---

## Installation

```bash
git clone https://github.com/<your-username>/security-platform-integrations.git
cd security-platform-integrations
uv sync
cp .env.example .env
# Edit .env with your credentials
```

To install dev/lint/test dependencies:

```bash
uv sync --group dev
```

## Security

All credentials are loaded from environment variables. See `.env.example` for required variables. Never commit `.env` or any file containing API keys.

To verify no secrets are present before pushing:
```bash
grep -rn "AKIA\|client_secret\s*=\s*['\"][^'\"]\|api_key\s*=\s*['\"][^'\"]" --include="*.py" --include="*.sh" .
```
