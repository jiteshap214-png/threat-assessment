"""
Unified Threat Assessment Engine & Security Advisory Synthesizer
Orchestrates multi-vector vulnerability scanning, CVSS/NIST risk aggregation,
and generates tailored remediation advisories.
"""

from typing import Dict, Any, List
import datetime
try:
    from .url_heuristics import analyze_url_threats
    from .header_scanner import scan_headers
    from .ssl_scanner import scan_ssl
    from .dns_scanner import scan_dns
except (ImportError, ValueError):
    from url_heuristics import analyze_url_threats
    from header_scanner import scan_headers
    from ssl_scanner import scan_ssl
    from dns_scanner import scan_dns
from advisory_db import get_advisory

def compute_security_grade(score: int) -> str:
    """Calculate letter grade based on aggregate security posture score."""
    if score >= 95:
        return "A+"
    elif score >= 85:
        return "A"
    elif score >= 70:
        return "B"
    elif score >= 55:
        return "C"
    elif score >= 40:
        return "D"
    else:
        return "F"

def compute_threat_level(score: int, critical_count: int) -> str:
    """Determine threat level classification."""
    if critical_count > 0 or score < 45:
        return "CRITICAL"
    elif score < 65:
        return "HIGH"
    elif score < 80:
        return "ELEVATED"
    elif score < 92:
        return "MODERATE"
    else:
        return "LOW"

def execute_threat_assessment(target: str, scan_mode: str = "auto") -> Dict[str, Any]:
    """
    Perform complete multi-vector digital threat assessment on the target.
    scan_mode can be 'auto', 'live', or 'simulate'.
    """
    target = target.strip()
    force_sim = (scan_mode == "simulate")
    start_time = datetime.datetime.utcnow()

    # 1. URL & Phishing Heuristic Scan
    url_results = analyze_url_threats(target)
    normalized_url = url_results["normalized_url"]
    hostname = url_results["hostname"]

    # 2. HTTP Security Header Audit
    header_results = scan_headers(normalized_url, force_simulation=force_sim)

    # 3. SSL/TLS Handshake & Certificate Inspection
    ssl_results = scan_ssl(hostname, force_simulation=force_sim)

    # 4. DNS & Mail Security Check
    dns_results = scan_dns(hostname, force_simulation=force_sim)

    # Combine All Findings
    raw_findings = (
        url_results.get("findings", []) +
        header_results.get("findings", []) +
        ssl_results.get("findings", []) +
        dns_results.get("findings", [])
    )

    # Deduplicate findings by advisory_id + title
    seen_ids = set()
    deduped_findings: List[Dict[str, Any]] = []
    for f in raw_findings:
        key = f"{f.get('advisory_id')}:{f.get('title')}"
        if key not in seen_ids:
            seen_ids.add(key)
            # Enrich with advisory database metadata
            adv_meta = get_advisory(f.get("advisory_id", ""))
            enriched_finding = {
                **f,
                "cwe_id": adv_meta.get("cwe_id", "CWE-693"),
                "owasp_category": adv_meta.get("owasp_category", "A05:2021-Security Misconfiguration"),
                "nist_framework": adv_meta.get("nist_framework", "PR.IP-1"),
                "remediation_summary": adv_meta.get("remediation_summary", ""),
                "remediation_code": adv_meta.get("remediation_code", {})
            }
            deduped_findings.append(enriched_finding)

    # Severity distribution
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0}
    for item in deduped_findings:
        sev = item.get("severity", "LOW").upper()
        if sev in severity_counts:
            severity_counts[sev] += 1

    # Weighted Composite Score Calculation
    # Weights:
    # - Header Security: 30%
    # - SSL/TLS: 25%
    # - URL / Phishing Heuristics: 25%
    # - DNS & Mail Posture: 20%
    w_headers = header_results.get("score", 70) * 0.30
    w_ssl = ssl_results.get("score", 70) * 0.25
    w_url = url_results.get("score", 70) * 0.25
    w_dns = dns_results.get("score", 70) * 0.20

    raw_overall = int(round(w_headers + w_ssl + w_url + w_dns))
    overall_score = max(5, min(100, raw_overall))

    grade = compute_security_grade(overall_score)
    threat_level = compute_threat_level(overall_score, severity_counts["CRITICAL"])

    # Threat Radar Coordinates (Normalized 0-100)
    radar_data = [
        {"axis": "Header Defense", "score": header_results.get("score", 0)},
        {"axis": "Transport Security (TLS)", "score": ssl_results.get("score", 0)},
        {"axis": "URL & Domain Integrity", "score": url_results.get("score", 0)},
        {"axis": "DNS & Identity Posture", "score": dns_results.get("score", 0)}
    ]

    # Executive Summary Narrative
    if threat_level in ["CRITICAL", "HIGH"]:
        exec_summary = (
            f"Assessment of '{hostname}' revealed significant cybersecurity vulnerabilities and exposure vectors "
            f"(Overall Posture: {overall_score}/100, Grade {grade}). {severity_counts['CRITICAL']} Critical and "
            f"{severity_counts['HIGH']} High severity findings require prompt remediation to prevent compromise, "
            f"session hijacking, or phishing exploitation."
        )
    elif threat_level == "ELEVATED":
        exec_summary = (
            f"Assessment of '{hostname}' identified moderate security exposure (Score: {overall_score}/100, Grade {grade}). "
            f"Key browser defense headers or mail authentication controls are missing, presenting attack vectors "
            f"that should be addressed to achieve standard industry compliance."
        )
    else:
        exec_summary = (
            f"Assessment of '{hostname}' demonstrates a hardened digital security posture (Score: {overall_score}/100, Grade {grade}). "
            f"Encryption, browser security headers, and domain integrity controls align closely with NIST and OWASP benchmarks."
        )

    end_time = datetime.datetime.utcnow()
    scan_duration = round((end_time - start_time).total_seconds(), 2)

    return {
        "target": target,
        "normalized_url": normalized_url,
        "hostname": hostname,
        "timestamp": datetime.datetime.utcnow().isoformat(),
        "scan_duration_sec": scan_duration,
        "overall_score": overall_score,
        "grade": grade,
        "threat_level": threat_level,
        "severity_counts": severity_counts,
        "radar_data": radar_data,
        "executive_summary": exec_summary,
        "findings": deduped_findings,
        "vectors": {
            "url_heuristics": url_results,
            "headers": header_results,
            "ssl_tls": ssl_results,
            "dns": dns_results
        }
    }
