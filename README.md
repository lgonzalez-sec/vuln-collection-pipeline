# vuln-collection-pipeline

Automated vulnerability data collection pipeline for enterprise environments.  
Orchestrates three independent collectors to consolidate security findings from **OpenVAS**, **Wazuh CVE detection**, and **Wazuh SCA** into structured CSV outputs for reporting and further analysis.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                   vuln-collection-pipeline                       │
│                                                                 │
│   orchestrator.py                                               │
│       │                                                         │
│       ├── Stage 1: OpenVAS (SSH + SFTP)                        │
│       │       │                                                 │
│       │       ├── SSH into OpenVAS host                        │
│       │       ├── Trigger GVM export script remotely           │
│       │       └── SFTP: download report to results/            │
│       │                                                         │
│       ├── Stage 2: Wazuh — Agent Vulnerabilities (CVE)         │
│       │       │                                                 │
│       │       ├── Discover agents via Scroll API               │
│       │       ├── Fetch CVEs per agent (paginated scroll)      │
│       │       ├── Resolve IP + network segment per agent       │
│       │       └── Export → results/Wazuh_YYYY-MM-DD.csv        │
│       │                                                         │
│       └── Stage 3: Wazuh — SCA                                 │
│               │                                                 │
│               ├── JWT auth with auto-renewal (10 min)          │
│               ├── Fetch SCA policies per agent                 │
│               ├── Fetch all policy checks (exponential retry)  │
│               └── Export → results/sca_YYYY-MM-DD.csv          │
│                                                                 │
│   core.py — shared config, session factory, network classifier  │
└─────────────────────────────────────────────────────────────────┘
```

Each stage is **independent** — a failure in one is logged but does not abort the rest.

---

## Collectors

| Stage | Collector | Source | Output |
|---|---|---|---|
| 1 | OpenVAS | GVM API (via SSH) | `OpenVAS_MM-YYYY.txt` |
| 2 | `vuln_wazuh.py` | Wazuh OpenSearch (CVE index) | `Wazuh_YYYY-MM-DD.csv` |
| 3 | `sca_wazuh.py` | Wazuh Manager API (SCA) | `sca_YYYY-MM-DD.csv` |

---

## Technical highlights

- **SSH + SFTP orchestration** via `paramiko` — triggers remote scan export and downloads the report without manual intervention
- **OpenSearch Scroll API** — handles agents with thousands of CVE records across paginated scroll windows
- **JWT auto-renewal** — Wazuh Manager tokens refreshed every 10 minutes during long collection runs
- **Exponential backoff retry** — per-agent retry with configurable delays to handle transient API errors
- **IP-to-segment classification** — each finding is enriched with the network segment (MGMT, SERVERS, WORKSTATIONS, etc.) for contextual prioritization
- **IP cache** — agent IP lookups cached in-memory to avoid redundant SQL queries against OpenSearch

---

## Setup

### 1. Clone the repository

```bash
git clone https://github.com/lgonzalez-sec/vuln-collection-pipeline.git
cd vuln-collection-pipeline
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env with your Wazuh URLs, credentials, OpenVAS host, and network segments
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. SSH key setup (for OpenVAS collection)

```bash
# Generate a key pair if you don't have one
ssh-keygen -t rsa -b 4096 -f ~/.ssh/openvas_key

# Copy the public key to the OpenVAS host
ssh-copy-id -i ~/.ssh/openvas_key.pub scanner@openvas.lab.local
```

### 5. Run

```bash
# Run all stages
python orchestrator.py

# Run a specific stage
python orchestrator.py --only openvas
python orchestrator.py --only wazuh-vm
python orchestrator.py --only wazuh-sca
```

### 6. Run with Docker

```bash
docker build -t vuln-collection-pipeline .
docker run --env-file .env -v $(pwd)/results:/app/results vuln-collection-pipeline
```

---

## Project structure

```
vuln-collection-pipeline/
├── orchestrator.py              # Pipeline entry point
├── core.py                      # Shared config, session factory, helpers
├── collectors/
│   ├── vuln_wazuh.py            # Wazuh CVE collector (Scroll API)
│   └── sca_wazuh.py             # Wazuh SCA collector (Manager API)
├── .env.example
├── requirements.txt
├── Dockerfile
└── .gitignore
```

---

## Output format

**Wazuh CVE (`Wazuh_YYYY-MM-DD.csv`)**

| Agent | Name | IP | Package | Severity | CVE | Condition | Date | Segment |
|---|---|---|---|---|---|---|---|---|

**Wazuh SCA (`sca_YYYY-MM-DD.csv`)** — pipe-delimited (`|`)

| title | result | id | condition | description | rationale | remediation | agent_id | agent_name | agent_ip | date | segment |
|---|---|---|---|---|---|---|---|---|---|---|---|

---

## Requirements

- Python 3.10+
- SSH access to OpenVAS host (key-based auth recommended)
- Wazuh 4.x — OpenSearch API + Manager API accessible
- Network access to all configured endpoints

---

## Security notes

- All credentials loaded from environment variables — never hardcoded
- SSH key path configured via `.env` — password auth supported but key auth recommended
- Collected CSVs excluded from version control via `.gitignore`

---

## Author

**Lautaro Gonzalez** — Cybersecurity Analyst  
[linkedin.com/in/ltgonzalez](https://linkedin.com/in/ltgonzalez)
