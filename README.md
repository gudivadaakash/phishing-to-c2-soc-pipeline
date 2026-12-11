# 🛡️ End-to-End Phishing-to-C2 Detection & Automated SOAR Triage Pipeline

![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-red)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Sigma](https://img.shields.io/badge/Sigma-Rules-orange)
![Splunk](https://img.shields.io/badge/Splunk-SPL-black)
![Status](https://img.shields.io/badge/Status-Portfolio%20Project-green)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

## 📌 Executive Summary

This project simulates a **realistic, multi-stage enterprise intrusion** — from a phishing-delivered macro payload through persistence, internal discovery, and encrypted Command & Control (C2) beaconing — and builds the **full detection-to-response pipeline** a SOC Level 1 analyst would own:

1. **Detect** the attack chain using production-style **Splunk SPL** and vendor-agnostic **Sigma** rules mapped to MITRE ATT&CK.
2. **Enrich & Triage** raised alerts automatically with a **Python SOAR playbook** that extracts IOCs, queries threat-intel sources (VirusTotal / AbuseIPDB), scores severity, and generates a structured triage ticket.
3. **Respond & Report** with a formal **NIST SP 800-61–aligned Incident Response report**, including timeline, root cause, containment/eradication, and lessons learned.

The goal: demonstrate the full SOC Analyst workflow — *log → detection → enrichment → triage → IR documentation* — in a single, runnable, recruiter-reviewable repository.

> 💡 Everything runs **offline, out-of-the-box**, using the bundled sample Sysmon dataset and a `--demo` flag — no paid API keys required to evaluate this project.

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A[📧 Phishing Email<br/>Malicious Macro Attachment] -->|T1566.001| B[🖥️ Endpoint<br/>winword.exe spawns cmd.exe/powershell.exe]
    B -->|T1059.001| C[⚙️ Persistence<br/>schtasks.exe creates scheduled task]
    C -->|T1053.005| D[🔍 Discovery<br/>net.exe / nltest.exe AD enumeration]
    D -->|T1087| E[🌐 C2 Beaconing<br/>HTTPS to external IP, regular interval]
    E -->|T1071.001| F[(Sysmon Event Logs<br/>EventID 1, 3, 11)]
    F --> G[🔎 Detection Layer<br/>Splunk SPL + Sigma Rules]
    G --> H[🤖 SOAR Playbook<br/>enrich_and_triage.py]
    H --> I[🧪 IOC Enrichment<br/>VirusTotal · AbuseIPDB]
    I --> J[📊 Severity Scoring<br/>& Triage Ticket JSON]
    J --> K[📄 Incident Report<br/>NIST SP 800-61]

    style A fill:#ffdddd,stroke:#cc0000
    style E fill:#ffdddd,stroke:#cc0000
    style G fill:#ddeeff,stroke:#0055aa
    style H fill:#ddffdd,stroke:#00aa44
    style K fill:#fff6cc,stroke:#cc9900
```

**Pipeline stages:**

| Stage | Component | What it does |
|---|---|---|
| 1 | `sample_data/simulated_sysmon_logs.json` | Synthetic Sysmon telemetry (benign + malicious) for Process Create (1), Network Connect (3), File Create (11) |
| 2 | `detections/splunk_queries.spl` | SPL searches to surface each attack-chain stage from raw logs |
| 3 | `detections/sigma_rules.yml` | Portable, SIEM-agnostic detection logic mapped to ATT&CK technique IDs |
| 4 | `soar_automation/enrich_and_triage.py` | Ingests a raised alert, extracts IOCs, enriches via TI APIs (or offline demo data), scores severity, emits a triage ticket |
| 5 | `incident_response/INCIDENT_REPORT_IR-2026-001.md` | Formal post-incident report following NIST SP 800-61 structure |

---

## 🎯 MITRE ATT&CK Coverage

| Tactic | Technique ID | Technique Name | Detection Artifact |
|---|---|---|---|
| Initial Access | **T1566.001** | Phishing: Spearphishing Attachment | `splunk_queries.spl` → Query 1, `sigma_rules.yml` → Rule 1 |
| Execution | **T1059.001** | Command and Scripting Interpreter: PowerShell | `splunk_queries.spl` → Query 1, `sigma_rules.yml` → Rule 1 |
| Persistence | **T1053.005** | Scheduled Task/Job: Scheduled Task | `splunk_queries.spl` → Query 2, `sigma_rules.yml` → Rule 2 |
| Discovery | **T1087** | Account Discovery (Domain Account) | `splunk_queries.spl` → Query 2, `sigma_rules.yml` → Rule 2 |
| Command & Control | **T1071.001** | Application Layer Protocol: Web Protocols (HTTPS beaconing) | `splunk_queries.spl` → Query 3, `sigma_rules.yml` → Rule 3 |

---

## 📂 Repository Structure

```
phishing-to-c2-soc-pipeline/
├── README.md
├── detections/
│   ├── splunk_queries.spl
│   └── sigma_rules.yml
├── soar_automation/
│   └── enrich_and_triage.py
├── sample_data/
│   └── simulated_sysmon_logs.json
├── incident_response/
│   └── INCIDENT_REPORT_IR-2026-001.md
└── resume_bullets.md
```

---

## ⚙️ Setup & Usage

### Prerequisites
- Python 3.10+
- No paid accounts required for the demo path (optional: free-tier VirusTotal / AbuseIPDB API keys for live enrichment)

### 1. Clone the repository
```bash
git clone https://github.com/<your-username>/phishing-to-c2-soc-pipeline.git
cd phishing-to-c2-soc-pipeline
```

### 2. Install dependencies
```bash
pip install -r soar_automation/requirements.txt
```

### 3. Run the SOAR triage playbook offline (no API keys needed)
```bash
python soar_automation/enrich_and_triage.py --demo --input sample_data/simulated_sysmon_logs.json
```
This runs entirely against the bundled sample dataset, extracts the malicious IOCs from the simulated attack chain, applies mock threat-intel verdicts, and prints a structured triage ticket to stdout (and saves it to `triage_ticket_output.json`).

### 4. Run with live threat-intel enrichment (optional)
```bash
export VT_API_KEY="YOUR_VT_API_KEY"
export ABUSEIPDB_API_KEY="YOUR_ABUSEIPDB_API_KEY"
python soar_automation/enrich_and_triage.py --input path/to/real_alert.json
```

### 5. Load detections into your own lab
- Import `detections/splunk_queries.spl` searches into Splunk (adjust `index=` / `sourcetype=` to match your Sysmon TA).
- Import `detections/sigma_rules.yml` into any Sigma-compatible pipeline (e.g., convert with [`sigma-cli`](https://github.com/SigmaHQ/sigma-cli) / `pySigma` to your SIEM's query language).

### 6. Review the incident report
Read `incident_response/INCIDENT_REPORT_IR-2026-001.md` for the full narrative write-up of how this simulated intrusion would be investigated and closed out by a SOC team.

---

## 🧠 Key Takeaways / Skills Demonstrated

- **Detection engineering**: translating a multi-stage ATT&CK chain into both Splunk SPL and vendor-agnostic Sigma rules, with false-positive tuning considerations.
- **SOAR / automation scripting**: building a Python playbook that performs IOC extraction, threat-intel enrichment, deterministic severity scoring, and structured ticket generation.
- **Log analysis**: working directly with realistic Windows Sysmon Event IDs (1, 3, 11) and distinguishing malicious activity from benign noise.
- **Incident response documentation**: producing a NIST SP 800-61–aligned report covering the full lifecycle (detection → analysis → containment → eradication → recovery → lessons learned).
- **MITRE ATT&CK fluency**: mapping observed behavior to specific tactic/technique IDs to support consistent, framework-aligned reporting.

---

## ⚠️ Disclaimer

All logs, IOCs (IP addresses, hashes, domains), and the incident described in this repository are **entirely synthetic** and created for educational/portfolio purposes only. No real systems, organizations, or malware were involved. API keys shown are placeholders.

---

## 👤 Author

**Gudivada Akash**
📍 Bengaluru, India | 🔗 [LinkedIn](https://linkedin.com/in/gudivada-akash)

*Built as a hands-on portfolio project while preparing for SOC Analyst (L1) / Junior Blue Team roles.*
