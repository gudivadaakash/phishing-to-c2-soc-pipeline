# Resume Bullets & LinkedIn Summary — Phishing-to-C2 Detection Pipeline Project

Use these on your resume under a "Projects" section and/or paste the LinkedIn version into your profile's Featured/About section. Swap in real numbers if you expand the project (e.g., actual GitHub stars, real detection run times).

## Resume Bullets (Projects Section)

**End-to-End Phishing-to-C2 Detection & Automated SOAR Triage Pipeline** | *Personal Project* | [GitHub Link]

- Engineered a full-stack detection pipeline simulating a 5-stage MITRE ATT&CK intrusion chain (T1566.001 → T1071.001), authoring **3 production-grade Splunk SPL queries and 5 vendor-agnostic Sigma rules** covering phishing execution, persistence, discovery, and C2 beaconing.
- Built a **Python SOAR triage playbook** that automates IOC extraction (IPs, hashes, domains), threat-intelligence enrichment (VirusTotal/AbuseIPDB), and deterministic severity scoring — reducing a multi-step manual triage process to a **single automated script execution**.
- Designed a **100% offline-runnable demo mode** with a bundled mock threat-intel dataset, enabling the full detection-to-triage workflow to be validated and demonstrated without requiring paid API access.
- Authored a **NIST SP 800-61–aligned incident response report** covering timeline reconstruction, IOC cataloging, root cause analysis, and 6 prioritized remediation recommendations for a simulated enterprise compromise.
- Tuned detection logic against **realistic false-positive scenarios** (legitimate SCCM automation, Teams heartbeat traffic, helpdesk account queries), documenting FP-reduction strategies for each of the 3 core detection rules.

## LinkedIn "About" / Summary Snippet

Aspiring SOC Analyst with hands-on, project-based experience across the full detection-to-response lifecycle. Built an end-to-end portfolio project simulating a realistic phishing-to-C2 intrusion — writing Splunk SPL and Sigma detection rules mapped to MITRE ATT&CK, a Python-based SOAR playbook for automated IOC enrichment and severity triage, and a NIST SP 800-61–aligned incident response report. Comfortable working across SIEM query logic, Python automation, and structured incident documentation. Actively seeking SOC Analyst (L1) / Junior Blue Team opportunities where I can bring this detection-engineering mindset to a live security operations environment.

## Short Version (for resume header / tagline use)

*Built and documented a full SOC detection pipeline — from Sysmon telemetry through MITRE-mapped Splunk/Sigma detections to automated Python-based SOAR triage and NIST-aligned incident reporting.*

## Interview Talking Points (not for resume, but useful to rehearse)

- **Why this project?** Demonstrates the complete SOC Analyst workflow end-to-end rather than an isolated skill, mirroring how a real alert moves from raw telemetry to a closed incident.
- **What was the hardest part?** Tuning detections to minimize false positives (e.g., distinguishing SCCM's legitimate scheduled tasks from the malicious persistence task) — shows awareness that detection engineering isn't just "write a query that matches," it's "write a query that's actually usable in production."
- **What would you add next?** Integrating a real SIEM (Splunk free trial / ELK) to run the detections live, and adding a Slack/Teams webhook to the SOAR script so triage tickets post automatically to an incident channel.
