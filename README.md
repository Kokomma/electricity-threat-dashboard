# 🛡️ Electricity Infrastructure Threat Dashboard — SEC-001

> **Cybersecurity monitoring dashboard for Nigerian power sector ICS/OT systems — simulated SCADA attack logs, MITRE ATT&CK for ICS tagging, ELK Stack, and automated detection rules.**

![ELK](https://img.shields.io/badge/ELK_Stack-8.13-005571?logo=elastic)
![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker)
![MITRE](https://img.shields.io/badge/MITRE_ATT%26CK-ICS-red)

---

## 🎯 Problem Statement

Nigeria's electricity infrastructure is **critical national infrastructure** — yet most DisCos operate SCADA systems with zero security monitoring. ICS-specific threats (DNP3 replay, GOOSE spoofing, Modbus manipulation) are entirely unknown to IT security teams, and NERC has no standardised framework for DisCo cybersecurity reporting.

**This project builds a proof-of-concept ICS threat monitoring dashboard:**
- 10 realistic attack scenarios targeting Nigerian grid assets
- Every event tagged to MITRE ATT&CK for ICS (T0800–T0891)
- Full ELK Stack via Docker Compose (Elasticsearch + Logstash + Kibana)
- 5 Kibana SIEM detection rules with automated severity alerting
- GeoIP enrichment and ICS protocol-aware escalation

---

## 🏗️ Architecture

┌──────────────────────────────────────────────────────────────┐
│              ATTACK SIMULATION (log_generator.py)            │
│  10 scenarios: Brute Force | Modbus Scan | IEC 61850 Trip    │
│  DNP3 Replay | Data Exfil | Ransomware | Phishing | PLC Manip│
│  Output: logs/ics_security_events.jsonl                      │
└─────────────────────┬────────────────────────────────────────┘
│ Filebeat ships logs
▼
┌─────────────────────────────────────────────────────────────┐
│                    LOGSTASH                                   │
│  JSON parse → GeoIP enrichment → Severity scoring           │
│  ICS protocol tagging → MITRE ID extraction                 │
└─────────────────────┬───────────────────────────────────────┘
▼
┌─────────────────────────────────────────────────────────────┐
│                 ELASTICSEARCH                                 │
│  Index: nserc-ics-threats-YYYY.MM.DD                        │
└─────────────────────┬───────────────────────────────────────┘
▼
┌─────────────────────────────────────────────────────────────┐
│                    KIBANA                                     │
│  Threat Overview · MITRE Heatmap · Geo Attack Map           │
│  5 Detection Rules · Alert Timeline · DisCo Breakdown       │
└─────────────────────────────────────────────────────────────┘
---

## 🚀 Quick Start (Local Demo)

### Prerequisites
- Python 3.11+
- Docker Desktop

### 1. Install dependencies
```bash
git clone https://github.com/Kokomma/electricity-threat-dashboard
cd electricity-threat-dashboard
pip install -r requirements.txt
```

### 2. Start Elasticsearch and Kibana
```bash
docker compose up -d
```

Wait until Elasticsearch is healthy, then confirm Kibana is ready at [http://localhost:5601](http://localhost:5601).

### 3. Generate and index the simulated events
```bash
python log_generator/log_generator.py
python detection/ingest_logs.py
```

The generator saves the simulated events under `logs/`. The ingestion script sends them to Elasticsearch, adding an `@timestamp` field for Kibana.

### 4. Create the Kibana data view and detection rules
```bash
python detection/setup_kibana.py
```

Open Kibana and go to **Analytics → Discover**, then select **NSERC ICS Threat Logs**. The setup script also attempts to create five detection rules and reports any rules the local Kibana edition does not support.

Stop the containers with `docker compose down`. These generated events are synthetic and are for demonstration only.

---

## 💼 Business Impact

> *"Demonstrates a production-ready ICS security monitoring capability for Nigerian DisCos — a near-zero-competition niche in Nigerian cybersecurity consulting. Maps directly to NERC CIP compliance requirements being introduced for licensed DisCos, positioning this as a consulting offering worth ₦15–50M per engagement."*

---

## 🛠️ Tools Used

| Tool | Purpose |
|------|---------|
| Python 3.11 | Log generation, Kibana setup |
| Elasticsearch 8.13 | Search and analytics engine |
| Python requests | Bulk event ingestion into Elasticsearch |
| Kibana 8.13 | Visualisation and SIEM |

| Docker Compose | Full stack orchestration |
| MITRE ATT&CK for ICS | Threat classification framework |

---

*Built by Ella — Portfolio | [LinkedIn](https://linkedin.com/in/emmanuella-samuel/) | [GitHub](https://github.com/Kokomma)*
