"""
HTTP Security Headers & Transport Guard Scanner
Evaluates server response headers against OWASP Secure Headers Project and NIST benchmarks.
"""

from typing import Dict, Any, List, Optional, Tuple
import urllib.request
import urllib.error
import ssl

RECOMMENDED_HEADERS = {
    "strict-transport-security": {
        "name": "Strict-Transport-Security",
        "weight": 25,
        "advisory_id": "ADV-SEC-HSTS-MISSING",
        "description": "Enforces secure HTTPS communication and prevents SSL-stripping MITM attacks."
    },
    "content-security-policy": {
        "name": "Content-Security-Policy",
        "weight": 25,
        "advisory_id": "ADV-SEC-CSP-MISSING",
        "description": "Defines approved sources of executable script, styles, and media to thwart XSS."
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "weight": 15,
        "advisory_id": "ADV-SEC-X-FRAME-OPTIONS",
        "description": "Prevents clickjacking by controlling whether the site may be framed."
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "weight": 10,
        "advisory_id": "ADV-SEC-X-CONTENT-TYPE",
        "description": "Prevents MIME-type sniffing of uploaded media as executable scripts."
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "weight": 10,
        "advisory_id": "ADV-SEC-REFERRER-POLICY",
        "description": "Controls how much referral information is sent with requests."
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "weight": 10,
        "advisory_id": "ADV-SEC-PERMISSIONS-POLICY",
        "description": "Restricts browser device features (camera, microphone, geolocation)."
    }
}

def fetch_live_headers(url: str, timeout: float = 4.0) -> Tuple[Dict[str, str], Optional[int], Optional[str]]:
    """Attempt live HTTP HEAD/GET request to collect response headers."""
    headers_dict: Dict[str, str] = {}
    error_msg: Optional[str] = None
    status_code = None

    # Ignore certificate verification issues during scan so we can still audit headers
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "DigitalThreatScanner/1.0 (CyberSecurityAuditor)"}
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as response:
            status_code = response.status
            for key, val in response.headers.items():
                headers_dict[key.lower()] = val
    except urllib.error.HTTPError as e:
        status_code = e.code
        for key, val in e.headers.items():
            headers_dict[key.lower()] = val
    except Exception as e:
        error_msg = str(e)

    return headers_dict, status_code, error_msg


def evaluate_headers(headers: Dict[str, str], is_simulated: bool = False) -> Dict[str, Any]:
    """Analyze collected headers and calculate score, vulnerabilities, and checklist."""
    findings: List[Dict[str, Any]] = []
    header_checklist: List[Dict[str, Any]] = []
    earned_points = 0
    total_points = sum(item["weight"] for item in RECOMMENDED_HEADERS.values())

    # 1. Audit core security headers
    for h_key, h_meta in RECOMMENDED_HEADERS.items():
        val = headers.get(h_key)
        if val:
            earned_points += h_meta["weight"]
            status = "PASS"
            notes = f"Present: {val[:80]}"
            # Granular checks
            if h_key == "strict-transport-security" and "includeSubDomains" not in val:
                notes += " (Warning: missing includeSubDomains)"
            if h_key == "content-security-policy" and ("unsafe-inline" in val or "unsafe-eval" in val):
                notes += " (Caution: contains unsafe-inline or unsafe-eval directives)"
            header_checklist.append({
                "header": h_meta["name"],
                "status": status,
                "value": val,
                "notes": notes,
                "weight": h_meta["weight"]
            })
        else:
            header_checklist.append({
                "header": h_meta["name"],
                "status": "FAIL",
                "value": None,
                "notes": "Header missing from server response.",
                "weight": h_meta["weight"]
            })
            findings.append({
                "advisory_id": h_meta["advisory_id"],
                "title": f"Missing {h_meta['name']} Header",
                "category": "Browser Security" if "Policy" in h_meta["name"] or "Options" in h_meta["name"] else "Transport Security",
                "severity": "HIGH" if h_meta["weight"] >= 20 else ("MEDIUM" if h_meta["weight"] >= 15 else "LOW"),
                "cvss_score": 7.4 if h_meta["weight"] >= 25 else (5.3 if h_meta["weight"] >= 15 else 3.5),
                "description": f"The '{h_meta['name']}' header was not returned by the server. {h_meta['description']}",
                "impact": "Leaves client browsers unprotected against standard protocol and cross-site attack vectors."
            })

    # 2. Check for Information Leakage Headers
    server_header = headers.get("server")
    powered_by = headers.get("x-powered-by")
    aspnet_version = headers.get("x-aspnet-version")

    leakage_tokens = []
    if server_header and any(char.isdigit() for char in server_header):
        leakage_tokens.append(f"Server: {server_header}")
    if powered_by:
        leakage_tokens.append(f"X-Powered-By: {powered_by}")
    if aspnet_version:
        leakage_tokens.append(f"X-AspNet-Version: {aspnet_version}")

    if leakage_tokens:
        earned_points = max(0, earned_points - 10)
        findings.append({
            "advisory_id": "ADV-SEC-SERVER-BANNER",
            "title": "Software Version Disclosure via HTTP Headers",
            "category": "Information Disclosure",
            "severity": "LOW",
            "cvss_score": 2.6,
            "description": f"Server divulges specific platform software versions: {', '.join(leakage_tokens)}.",
            "impact": "Enables adversaries to quickly inventory known CVE exploits corresponding to exact versions."
        })

    # 3. Check Cookie Security Attributes
    set_cookie = headers.get("set-cookie", "")
    if set_cookie:
        cookie_issues = []
        if "secure" not in set_cookie.lower():
            cookie_issues.append("Missing 'Secure' flag")
        if "httponly" not in set_cookie.lower():
            cookie_issues.append("Missing 'HttpOnly' flag")
        if "samesite" not in set_cookie.lower():
            cookie_issues.append("Missing 'SameSite' flag")
        
        if cookie_issues:
            findings.append({
                "advisory_id": "ADV-SEC-COOKIE-FLAGS",
                "title": f"Insecure Session Cookie Flags ({', '.join(cookie_issues)})",
                "category": "Session & Identity",
                "severity": "HIGH",
                "cvss_score": 7.1,
                "description": f"Cookie sent with missing defensive flags: {', '.join(cookie_issues)}.",
                "impact": "Vulnerable to session theft via script injection (XSS) or eavesdropping on unencrypted channels."
            })

    header_score = int((earned_points / max(1, total_points)) * 100)
    header_score = max(0, min(100, header_score))

    return {
        "score": header_score,
        "is_simulated": is_simulated,
        "checklist": header_checklist,
        "findings": findings,
        "raw_headers": headers
    }

def get_simulated_headers_for_domain(hostname: str) -> Dict[str, str]:
    """Generate realistic headers for demonstration or offline/sandbox environments."""
    domain_lower = hostname.lower()
    
    # Well-hardened high-security enterprise preset
    if any(k in domain_lower for k in ["bank", "google", "github", "cloudflare", "secure"]):
        return {
            "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
            "content-security-policy": "default-src 'self'; script-src 'self' 'nonce-xyz123'; object-src 'none';",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "geolocation=(), camera=(), microphone=()",
            "server": "cloudflare",
            "set-cookie": "session_id=a987d65f4; Secure; HttpOnly; SameSite=Strict"
        }
    
    # Typical vulnerable / unhardened target preset
    if any(k in domain_lower for k in ["phish", "test", "vuln", "tk", "xyz", "demo", "login", "update"]):
        return {
            "server": "Apache/2.4.41 (Ubuntu)",
            "x-powered-by": "PHP/7.4.3",
            "set-cookie": "PHPSESSID=9a8d76e4c32b;"  # Missing Secure, HttpOnly, SameSite!
        }
        
    # Standard baseline
    return {
        "server": "nginx",
        "x-frame-options": "SAMEORIGIN",
        "x-content-type-options": "nosniff"
    }

def scan_headers(url: str, force_simulation: bool = False) -> Dict[str, Any]:
    """Primary entry point for header scanning with automatic live probe or resilient fallback."""
    from urllib.parse import urlparse
    parsed = urlparse(url)
    hostname = parsed.hostname or url

    if force_simulation:
        sim_headers = get_simulated_headers_for_domain(hostname)
        return evaluate_headers(sim_headers, is_simulated=True)

    headers, status, err = fetch_live_headers(url)
    if headers:
        res = evaluate_headers(headers, is_simulated=False)
        res["http_status"] = status
        return res
    else:
        # Fallback to simulated profile when network is unavailable (e.g. sandbox or intranet target)
        sim_headers = get_simulated_headers_for_domain(hostname)
        res = evaluate_headers(sim_headers, is_simulated=True)
        res["network_note"] = f"Live probe timed out or blocked ({err or 'network isolation'}). Generated heuristic evaluation."
        return res
