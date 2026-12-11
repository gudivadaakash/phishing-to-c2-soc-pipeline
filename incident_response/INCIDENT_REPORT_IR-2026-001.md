# Incident Report — IR-2026-001

**Classification:** Internal / Simulated Exercise — No Real Data Involved
**Framework:** NIST SP 800-61 Rev. 2 (Computer Security Incident Handling Guide)
**Prepared by:** Gudivada Akash (SOC Analyst, Level 1 — Portfolio Exercise)
**Date Prepared:** 03 December 2026
**Incident Status:** Closed — Remediated

---

## 1. Executive Summary

On **01 December 2026**, the Security Operations Center detected and triaged a multi-stage intrusion originating from a phishing email delivered to a Finance department workstation (`FIN-WKS-014.corp.local`). The attack progressed from a malicious macro-enabled Word document through PowerShell-based execution, scheduled-task persistence, Active Directory discovery, and ultimately periodic HTTPS beaconing to an external Command & Control (C2) infrastructure.

Automated detections (Splunk SPL / Sigma) flagged the activity within minutes of the initial beacon. The SOAR triage playbook enriched the extracted IOCs against threat intelligence sources, returning a **CRITICAL (severity score: 100/100)** classification. The affected endpoint was isolated, credentials were reset, and persistence mechanisms were removed within the containment window. No evidence of lateral movement or data exfiltration beyond the initial beaconing was identified.

**Note:** This incident, its host names, user accounts, IOCs, and artifacts are entirely synthetic, created for a security portfolio / training exercise. No real organization, system, or individual was affected.

---

## 2. Incident Classification

| Field | Value |
|---|---|
| Incident ID | IR-2026-001 |
| Incident Category (NIST) | CAT 1 — Unauthorized Access / Malicious Code |
| Severity | Critical |
| Affected Business Unit | Finance |
| Affected Asset(s) | `FIN-WKS-014.corp.local` (Windows 10 workstation) |
| Affected Account(s) | `CORP\j.alvarez` |
| Detection Source | Sysmon telemetry → SIEM correlation (SPL/Sigma) |
| MITRE ATT&CK Techniques | T1566.001, T1059.001, T1053.005, T1087, T1071.001 |

---

## 3. Timeline of Events (UTC)

| Timestamp | Event | ATT&CK Technique |
|---|---|---|
| 2026-12-01 09:14:02 | User `j.alvarez` opens phishing attachment `Q4_Invoice_Overdue_8821.docm` | T1566.001 |
| 2026-12-01 09:14:09 | `WINWORD.EXE` spawns obfuscated PowerShell (`-enc`, `-w hidden`) | T1059.001 |
| 2026-12-01 09:14:11 | Second-stage payload `stage2_payload.dll` dropped to `%TEMP%` | — |
| 2026-12-01 09:16:33 | Scheduled task `MicrosoftEdgeUpdateTaskMachineUA2` created for persistence (15-min interval) | T1053.005 |
| 2026-12-01 09:18:47 | `net group "Domain Admins" /domain` executed — privilege/account discovery | T1087 |
| 2026-12-01 09:19:02 | `nltest /domain_trusts` executed — domain trust enumeration | T1087 |
| 2026-12-01 09:20:15 | First outbound HTTPS beacon to `185.220.101.47:443` | T1071.001 |
| 2026-12-01 09:35:16 – 10:05:17 | Three additional low-jitter beacons (~15-min interval) to same C2 IP | T1071.001 |
| 2026-12-01 10:12:40 | SIEM correlation rule fires: "Low-Variance Periodic Beaconing" (Splunk Query 3) | — |
| 2026-12-01 10:14:02 | SOAR playbook auto-triages alert → CRITICAL (100/100) | — |
| 2026-12-01 10:19:00 | On-call Analyst (Tier 1) validates alert, escalates to Tier 2 | — |
| 2026-12-01 10:27:30 | Host `FIN-WKS-014` isolated from network via EDR | — |
| 2026-12-01 10:41:15 | `j.alvarez` AD credentials disabled and reset | — |
| 2026-12-01 11:30:00 | Malicious scheduled task and dropped payload removed; host re-imaged | — |
| 2026-12-01 14:00:00 | C2 IP `185.220.101.47` and domain `stage2-delivery.badactorinfra.net` blocked at perimeter firewall/proxy | — |
| 2026-12-02 09:00:00 | Mailbox sweep confirms no other recipients of the phishing document | — |
| 2026-12-03 17:00:00 | Incident formally closed; this report finalized | — |

---

## 4. Indicators of Compromise (IOC Table)

| IOC Type | Value | Context | TI Verdict |
|---|---|---|---|
| File Hash (SHA256) | `4A1B2C3D4E5F6A7B8C9D0E1F2A3B4C5D6E7F8A9B0C1D2E3F4A5B6C7D8E9F0A1B` | Obfuscated PowerShell downloader stage | Malicious (54/72 engines) |
| File Hash (SHA256) | `7B8C9D0E1F2A3B4C5D6E7F8A9B0C1D2E3F4A5B6C7D8E9F0A1B2C3D4E5F6A7B8C` | Dropped second-stage DLL payload | Malicious (61/72 engines) |
| File Hash (SHA256) | `1A2B3C4D5E6F7A8B9C0D1E2F3A4B5C6D7E8F9A0B1C2D3E4F5A6B7C8D9E0F1A2B` | Scheduled-task persistence payload | Malicious (48/72 engines) |
| IP Address | `185.220.101.47` | External C2 server (Tor exit-node-associated hosting) | Malicious (97% AbuseIPDB confidence) |
| Domain | `stage2-delivery.badactorinfra.net` | Payload staging / C2 domain | Malicious (39/90 engines) |
| Host | `FIN-WKS-014.corp.local` | Patient-zero workstation | Compromised — remediated |
| User Account | `CORP\j.alvarez` | Compromised account | Credentials reset |

---

## 5. Root Cause Analysis

**Initial Vector:** A phishing email with a malicious macro-enabled Word attachment (`Q4_Invoice_Overdue_8821.docm`) bypassed the email gateway's attachment filtering because the payload used a benign-looking invoice lure and a macro obfuscation technique that delayed execution until the document gained focus.

**Contributing Factors:**
1. Macro execution was **not restricted by Group Policy** for the Finance OU — macros from the internet were allowed to run without a warning block.
2. PowerShell **Constrained Language Mode** and **Script Block Logging** were not enforced on the affected endpoint, allowing the obfuscated downloader to execute and evade basic AMSI-level inspection.
3. The scheduled task was named to **masquerade as a legitimate Microsoft Edge update task**, which could have delayed manual detection had automated correlation not fired first.
4. No **egress filtering** was in place to block outbound connections to newly-observed/low-reputation external IPs by default.

**Root Cause:** Insufficient hardening of Office macro policy combined with a lack of PowerShell logging/restriction controls allowed a standard phishing lure to progress through execution, persistence, and C2 stages before any manual intervention — detection depended entirely on downstream network-beacon correlation rather than earlier-stage prevention.

---

## 6. Containment, Eradication, and Recovery

### Containment (Short-Term)
- Isolated `FIN-WKS-014.corp.local` from the network via EDR network-containment action.
- Disabled `CORP\j.alvarez` Active Directory account pending investigation.
- Blocked C2 IP (`185.220.101.47`) and domain (`stage2-delivery.badactorinfra.net`) at the perimeter firewall and web proxy.

### Eradication
- Removed the malicious scheduled task (`MicrosoftEdgeUpdateTaskMachineUA2`).
- Deleted the dropped second-stage payload (`stage2_payload.dll`) from `%TEMP%`.
- Re-imaged the affected workstation from a known-good golden image rather than attempting in-place cleanup, per policy for confirmed C2 compromise.
- Rotated the affected user's credentials and reviewed their AD group memberships for unauthorized changes (none found).

### Recovery
- Restored the rebuilt workstation to the user with updated endpoint protection and a refreshed group policy baseline (see Lessons Learned).
- Monitored the user account and host for 14 days post-recovery for any recurrence of beaconing or anomalous authentication — none observed.

---

## 7. Lessons Learned & Recommendations

| # | Recommendation | Priority | Owner |
|---|---|---|---|
| 1 | Enforce Group Policy to block Office macros originating from the internet (`Block macros from running in Office files from the Internet`) org-wide. | High | IT Security / GPO Admins |
| 2 | Enable PowerShell **Constrained Language Mode** and **Script Block / Module Logging** on all endpoints; forward logs to SIEM. | High | Endpoint Engineering |
| 3 | Implement **egress filtering**: default-deny outbound to IPs/domains not on an approved allow-list or with established reputation. | Medium | Network Security |
| 4 | Add a scheduled-task creation alert tuned to exclude known deployment service accounts (see `splunk_queries.spl` FP notes) to reduce time-to-detect for persistence techniques. | Medium | Detection Engineering |
| 5 | Conduct targeted phishing-awareness refresher training for the Finance department, given the invoice-themed lure used in this incident. | Medium | Security Awareness Team |
| 6 | Reduce mean-time-to-detect by correlating stage 1 (macro→PowerShell) and stage 2 (persistence+discovery) detections in real time rather than relying primarily on the later C2-beaconing stage. | High | SOC / Detection Engineering |

---

## 8. Appendix

- Full raw telemetry: `sample_data/simulated_sysmon_logs.json`
- Detection logic referenced: `detections/splunk_queries.spl`, `detections/sigma_rules.yml`
- Automated triage ticket generated for this incident: produced by `soar_automation/enrich_and_triage.py --demo`

*This report was produced as part of a hands-on SOC Analyst portfolio project and follows the structure of NIST SP 800-61 Rev. 2 for educational demonstration purposes.*
