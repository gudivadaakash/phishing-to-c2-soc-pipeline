#!/usr/bin/env python3
"""
enrich_and_triage.py
=====================================================================
End-to-End Phishing-to-C2 Detection & Automated SOAR Triage Pipeline
---------------------------------------------------------------------
A SOAR-style automation playbook that:
  1. Ingests a simulated alert / log bundle (JSON).
  2. Extracts IOCs (IP addresses, file hashes, domains) via regex.
  3. Enriches each IOC against threat-intel sources (VirusTotal,
     AbuseIPDB) — or against bundled offline mock data when run with
     --demo, so the script works out-of-the-box with no API keys.
  4. Calculates a deterministic severity score (0-100) from the
     enrichment results and the attack-chain context.
  5. Emits a structured triage ticket (JSON) ready to hand off to an
     analyst or forward into a ticketing system (Jira/ServiceNow/etc).

Usage:
    # Offline demo mode (no API keys required)
    python enrich_and_triage.py --demo --input ../sample_data/simulated_sysmon_logs.json

    # Live enrichment mode (requires free-tier API keys)
    export VT_API_KEY="YOUR_VT_API_KEY"
    export ABUSEIPDB_API_KEY="YOUR_ABUSEIPDB_API_KEY"
    python enrich_and_triage.py --input path/to/alert.json

Author: Gudivada Akash
=====================================================================
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import requests  # only required for live (non --demo) enrichment
except ImportError:  # pragma: no cover - requests is optional in --demo mode
    requests = None


# ---------------------------------------------------------------------------
# Constants & Regex Patterns
# ---------------------------------------------------------------------------

IPV4_PATTERN = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
SHA256_PATTERN = re.compile(r"\b[A-Fa-f0-9]{64}\b")
MD5_PATTERN = re.compile(r"\b[A-Fa-f0-9]{32}\b")
DOMAIN_PATTERN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b"
)
# Common TLDs used to filter the (intentionally broad) DOMAIN_PATTERN match
# down to plausible real domains, cutting out usernames (e.g. "s.patel")
# that otherwise satisfy the generic "word.word" shape.
_COMMON_TLDS = {
    "com", "net", "org", "io", "gov", "edu", "info", "biz", "co",
    "ru", "cn", "uk", "de", "xyz", "online", "site", "top", "club",
}

# RFC1918 private ranges excluded from IOC extraction (internal, not threat intel targets)
PRIVATE_IP_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.3",
                        "192.168.", "127.")

VT_API_KEY = os.environ.get("VT_API_KEY", "YOUR_VT_API_KEY")
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "YOUR_ABUSEIPDB_API_KEY")

VT_BASE_URL = "https://www.virustotal.com/api/v3"
ABUSEIPDB_BASE_URL = "https://api.abuseipdb.com/api/v2"

# Mock threat-intel verdicts used in --demo mode so the pipeline is fully
# runnable offline against the bundled sample_data/simulated_sysmon_logs.json
MOCK_TI_DATABASE: dict[str, dict[str, Any]] = {
    "185.220.101.47": {
        "source": "AbuseIPDB (mock)",
        "abuse_confidence_score": 97,
        "total_reports": 214,
        "country": "NL",
        "isp": "Suspicious Hosting Collective",
        "is_tor_exit_node": True,
        "verdict": "malicious",
    },
    "4a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b": {
        "source": "VirusTotal (mock)",
        "malicious_detections": 54,
        "total_engines": 72,
        "first_submission": "2026-11-28",
        "popular_threat_name": "Trojan.PowerShell.Downloader",
        "verdict": "malicious",
    },
    "7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c": {
        "source": "VirusTotal (mock)",
        "malicious_detections": 61,
        "total_engines": 72,
        "first_submission": "2026-11-29",
        "popular_threat_name": "Backdoor.Generic.StageTwo",
        "verdict": "malicious",
    },
    "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b": {
        "source": "VirusTotal (mock)",
        "malicious_detections": 48,
        "total_engines": 72,
        "first_submission": "2026-11-30",
        "popular_threat_name": "Trojan.SchtasksPersist",
        "verdict": "malicious",
    },
    "stage2-delivery.badactorinfra.net": {
        "source": "VirusTotal (mock)",
        "malicious_detections": 39,
        "total_engines": 90,
        "categories": ["malware", "phishing"],
        "verdict": "malicious",
    },
}


# ---------------------------------------------------------------------------
# Data Model
# ---------------------------------------------------------------------------

@dataclass
class IOC:
    """A single Indicator of Compromise extracted from alert data."""
    value: str
    ioc_type: str  # "ip" | "sha256" | "md5" | "domain"
    enrichment: dict[str, Any] = field(default_factory=dict)
    risk_points: int = 0


@dataclass
class TriageTicket:
    """Structured output handed off to an analyst / ticketing system."""
    ticket_id: str
    created_at: str
    alert_source: str
    severity_score: int
    severity_label: str
    attack_chain_stages: list[str]
    iocs: list[dict[str, Any]]
    recommended_actions: list[str]
    analyst_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "ticket_id": self.ticket_id,
            "created_at": self.created_at,
            "alert_source": self.alert_source,
            "severity_score": self.severity_score,
            "severity_label": self.severity_label,
            "attack_chain_stages": self.attack_chain_stages,
            "iocs": self.iocs,
            "recommended_actions": self.recommended_actions,
            "analyst_summary": self.analyst_summary,
        }


# ---------------------------------------------------------------------------
# IOC Extraction
# ---------------------------------------------------------------------------

def _is_private_ip(ip: str) -> bool:
    return ip.startswith(PRIVATE_IP_PREFIXES)


def extract_iocs(raw_text: str) -> list[IOC]:
    """
    Scan arbitrary alert/log text and extract candidate IOCs: public IPv4
    addresses, SHA256/MD5 hashes, and domain names. De-duplicates results.
    """
    found: dict[str, IOC] = {}

    for ip in IPV4_PATTERN.findall(raw_text):
        if _is_private_ip(ip) or ip not in found and ip.endswith((".0", ".255")):
            if _is_private_ip(ip):
                continue
        if ip not in found:
            found[ip] = IOC(value=ip, ioc_type="ip")

    for sha256 in SHA256_PATTERN.findall(raw_text):
        key = sha256.lower()
        if key not in found:
            found[key] = IOC(value=key, ioc_type="sha256")

    for md5 in MD5_PATTERN.findall(raw_text):
        key = md5.lower()
        # Avoid re-classifying a substring of an already-found SHA256 as MD5
        if key not in found and not any(key in h.value for h in found.values() if h.ioc_type == "sha256"):
            found[key] = IOC(value=key, ioc_type="md5")

    for domain in DOMAIN_PATTERN.findall(raw_text):
        lowered = domain.lower()
        # Skip obvious non-domain matches: file extensions, internal hostnames
        # (.local/.corp), and bare usernames with a dot that happen to match
        # the domain regex's shape.
        if lowered.endswith((".exe", ".dll", ".docm", ".docx", ".xlsx", ".ps1", ".json")):
            continue
        if lowered.endswith((".local", ".corp", ".internal", ".lan")):
            continue
        tld = lowered.rsplit(".", 1)[-1]
        if tld not in _COMMON_TLDS:
            continue
        if lowered not in found:
            found[lowered] = IOC(value=lowered, ioc_type="domain")

    return list(found.values())


# ---------------------------------------------------------------------------
# Threat Intelligence Enrichment
# ---------------------------------------------------------------------------

def enrich_ip_live(ip: str) -> dict[str, Any]:
    """Query AbuseIPDB for IP reputation. Requires ABUSEIPDB_API_KEY."""
    if requests is None:
        return {"error": "requests library not installed"}
    try:
        resp = requests.get(
            f"{ABUSEIPDB_BASE_URL}/check",
            headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {})
        return {
            "source": "AbuseIPDB",
            "abuse_confidence_score": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "verdict": "malicious" if data.get("abuseConfidenceScore", 0) >= 50 else "benign",
        }
    except Exception as exc:  # noqa: BLE001 - surface any API/network error to the ticket
        return {"source": "AbuseIPDB", "error": str(exc), "verdict": "unknown"}


def enrich_hash_live(file_hash: str) -> dict[str, Any]:
    """Query VirusTotal for file hash reputation. Requires VT_API_KEY."""
    if requests is None:
        return {"error": "requests library not installed"}
    try:
        resp = requests.get(
            f"{VT_BASE_URL}/files/{file_hash}",
            headers={"x-apikey": VT_API_KEY},
            timeout=10,
        )
        resp.raise_for_status()
        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values()) if stats else 0
        return {
            "source": "VirusTotal",
            "malicious_detections": malicious,
            "total_engines": total,
            "popular_threat_name": attrs.get("popular_threat_classification", {})
                .get("suggested_threat_label"),
            "verdict": "malicious" if malicious >= 5 else "benign",
        }
    except Exception as exc:  # noqa: BLE001
        return {"source": "VirusTotal", "error": str(exc), "verdict": "unknown"}


def enrich_domain_live(domain: str) -> dict[str, Any]:
    """Query VirusTotal for domain reputation. Requires VT_API_KEY."""
    if requests is None:
        return {"error": "requests library not installed"}
    try:
        resp = requests.get(
            f"{VT_BASE_URL}/domains/{domain}",
            headers={"x-apikey": VT_API_KEY},
            timeout=10,
        )
        resp.raise_for_status()
        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values()) if stats else 0
        return {
            "source": "VirusTotal",
            "malicious_detections": malicious,
            "total_engines": total,
            "categories": list(attrs.get("categories", {}).values()),
            "verdict": "malicious" if malicious >= 5 else "benign",
        }
    except Exception as exc:  # noqa: BLE001
        return {"source": "VirusTotal", "error": str(exc), "verdict": "unknown"}


def enrich_ioc_demo(ioc: IOC) -> dict[str, Any]:
    """Look up an IOC against the bundled offline mock threat-intel database."""
    result = MOCK_TI_DATABASE.get(ioc.value.lower())
    if result:
        return result
    return {"source": "mock-db", "verdict": "unknown", "note": "No match in offline demo dataset"}


def enrich_ioc(ioc: IOC, demo_mode: bool) -> dict[str, Any]:
    if demo_mode:
        return enrich_ioc_demo(ioc)
    if ioc.ioc_type == "ip":
        return enrich_ip_live(ioc.value)
    if ioc.ioc_type in ("sha256", "md5"):
        return enrich_hash_live(ioc.value)
    if ioc.ioc_type == "domain":
        return enrich_domain_live(ioc.value)
    return {"verdict": "unknown"}


# ---------------------------------------------------------------------------
# Severity Scoring
# ---------------------------------------------------------------------------

def score_ioc(ioc: IOC) -> int:
    """
    Assign 0-40 risk points to a single IOC based on its enrichment verdict.
    This feeds into the overall alert severity_score (0-100).
    """
    verdict = ioc.enrichment.get("verdict", "unknown")
    if verdict == "malicious":
        base = 30
        # Extra weight for very high-confidence findings
        confidence = ioc.enrichment.get("abuse_confidence_score", 0) or 0
        detections = ioc.enrichment.get("malicious_detections", 0) or 0
        if confidence >= 90 or detections >= 50:
            base += 10
        return min(base, 40)
    if verdict == "unknown":
        return 5
    return 0  # benign


ATTACK_STAGE_WEIGHTS = {
    "initial_access": 10,
    "execution": 10,
    "persistence": 15,
    "discovery": 10,
    "command_and_control": 25,
}


def detect_attack_chain_stages(raw_text: str) -> list[str]:
    """Infer which ATT&CK tactics are represented in the ingested data."""
    stages: list[str] = []
    lowered = raw_text.lower()
    if "winword.exe" in lowered or "excel.exe" in lowered or "t1566" in lowered:
        stages.append("initial_access")
    if "powershell.exe" in lowered or "-enc" in lowered or "t1059" in lowered:
        stages.append("execution")
    if "schtasks.exe" in lowered or "new-scheduledtask" in lowered or "t1053" in lowered:
        stages.append("persistence")
    if "nltest" in lowered or "net group" in lowered or "dsquery" in lowered or "t1087" in lowered:
        stages.append("discovery")
    if "destinationip" in lowered or "t1071" in lowered or "beacon" in lowered:
        stages.append("command_and_control")
    return stages


def calculate_severity(iocs: list[IOC], attack_stages: list[str]) -> tuple[int, str]:
    """
    Combine per-IOC risk points with attack-chain-stage weighting into a
    final 0-100 severity score, deterministic given the same inputs.
    """
    ioc_score = sum(score_ioc(ioc) for ioc in iocs)
    stage_score = sum(ATTACK_STAGE_WEIGHTS.get(stage, 0) for stage in attack_stages)

    total = min(ioc_score + stage_score, 100)

    if total >= 80:
        label = "CRITICAL"
    elif total >= 60:
        label = "HIGH"
    elif total >= 35:
        label = "MEDIUM"
    elif total >= 15:
        label = "LOW"
    else:
        label = "INFORMATIONAL"

    return total, label


# ---------------------------------------------------------------------------
# Recommended Actions & Summary Generation
# ---------------------------------------------------------------------------

def recommend_actions(severity_label: str, attack_stages: list[str]) -> list[str]:
    actions = []
    if severity_label in ("CRITICAL", "HIGH"):
        actions.append("Isolate affected endpoint(s) from the network immediately (NIST 800-61 Containment).")
        actions.append("Disable or reset credentials for the affected user account(s).")
    if "persistence" in attack_stages:
        actions.append("Enumerate and remove unauthorized scheduled tasks / autoruns on affected hosts.")
    if "command_and_control" in attack_stages:
        actions.append("Block identified C2 IP/domain IOCs at the perimeter firewall and web proxy.")
    if "discovery" in attack_stages:
        actions.append("Review Active Directory audit logs for unauthorized account/group queries from the affected user.")
    if "initial_access" in attack_stages:
        actions.append("Search mail gateway logs for other recipients of the same phishing attachment; purge from mailboxes.")
    actions.append("Escalate to Tier 2 / Incident Response for full forensic timeline and root cause analysis.")
    actions.append("Document findings and update the IR report (see incident_response/).")
    return actions


def build_analyst_summary(iocs: list[IOC], attack_stages: list[str], severity_label: str) -> str:
    malicious_iocs = [i for i in iocs if i.enrichment.get("verdict") == "malicious"]
    stage_str = " -> ".join(s.replace("_", " ").title() for s in attack_stages) or "Unknown"
    return (
        f"Automated triage identified a {severity_label}-severity alert spanning the attack chain: "
        f"{stage_str}. {len(malicious_iocs)} of {len(iocs)} extracted IOC(s) returned a malicious "
        f"verdict from threat intelligence enrichment. Immediate analyst review recommended; see "
        f"recommended_actions for suggested containment steps."
    )


# ---------------------------------------------------------------------------
# Main Playbook Logic
# ---------------------------------------------------------------------------

def run_playbook(input_path: Path, demo_mode: bool) -> TriageTicket:
    raw_data = input_path.read_text(encoding="utf-8")

    # Pretty-print JSON dumped back to text gives extraction functions a
    # consistent string surface whether the input is a single alert object
    # or the full sample Sysmon log bundle.
    try:
        parsed = json.loads(raw_data)
        search_text = json.dumps(parsed)
    except json.JSONDecodeError:
        search_text = raw_data

    iocs = extract_iocs(search_text)
    attack_stages = detect_attack_chain_stages(search_text)

    for ioc in iocs:
        ioc.enrichment = enrich_ioc(ioc, demo_mode)
        ioc.risk_points = score_ioc(ioc)

    severity_score, severity_label = calculate_severity(iocs, attack_stages)
    actions = recommend_actions(severity_label, attack_stages)
    summary = build_analyst_summary(iocs, attack_stages, severity_label)

    ticket = TriageTicket(
        ticket_id=f"TRIAGE-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
        created_at=datetime.now(timezone.utc).isoformat(),
        alert_source=str(input_path.name),
        severity_score=severity_score,
        severity_label=severity_label,
        attack_chain_stages=attack_stages,
        iocs=[
            {
                "value": ioc.value,
                "type": ioc.ioc_type,
                "risk_points": ioc.risk_points,
                "enrichment": ioc.enrichment,
            }
            for ioc in iocs
        ],
        recommended_actions=actions,
        analyst_summary=summary,
    )
    return ticket


def main() -> int:
    parser = argparse.ArgumentParser(
        description="SOAR-style IOC enrichment and triage ticket generator "
                    "for the Phishing-to-C2 detection pipeline."
    )
    parser.add_argument(
        "--input", type=str, required=True,
        help="Path to a JSON alert or log bundle to triage.",
    )
    parser.add_argument(
        "--demo", action="store_true",
        help="Run fully offline using the bundled mock threat-intel database "
             "(no API keys required). Recommended for first-time/reviewer use.",
    )
    parser.add_argument(
        "--output", type=str, default="triage_ticket_output.json",
        help="Path to write the resulting triage ticket JSON (default: %(default)s).",
    )
    args = parser.parse_args()

    input_path = Path(args.input)
    if not input_path.exists():
        print(f"[ERROR] Input file not found: {input_path}", file=sys.stderr)
        return 1

    if not args.demo and requests is None:
        print(
            "[WARN] 'requests' library not installed and --demo not set. "
            "Install requests, set VT_API_KEY/ABUSEIPDB_API_KEY, or re-run with --demo.",
            file=sys.stderr,
        )

    if not args.demo and (VT_API_KEY == "YOUR_VT_API_KEY" or ABUSEIPDB_API_KEY == "YOUR_ABUSEIPDB_API_KEY"):
        print(
            "[INFO] No live API keys detected in environment — falling back to --demo mode.",
            file=sys.stderr,
        )
        args.demo = True

    ticket = run_playbook(input_path, demo_mode=args.demo)
    ticket_dict = ticket.to_dict()

    print(json.dumps(ticket_dict, indent=2))

    output_path = Path(args.output)
    output_path.write_text(json.dumps(ticket_dict, indent=2), encoding="utf-8")
    print(f"\n[+] Triage ticket written to {output_path.resolve()}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
