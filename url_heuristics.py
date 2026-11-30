"""
URL Heuristics, Shannon Entropy, Punycode, and Phishing Analysis Module
Evaluates lexical attributes, entropy, brand impersonation, and spoofing indicators.
"""

import math
import re
from urllib.parse import urlparse
from typing import Dict, Any, List, Tuple

HIGH_RISK_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "buzz", "fit", "work",
    "icu", "click", "download", "racing", "kim", "stream", "loan", "cam",
    "country", "link", "party", "trade", "bid", "webcam"
}

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "verification", "account", "secure",
    "banking", "update", "recovery", "wallet", "support", "billing",
    "invoice", "password", "authenticate", "auth", "confirm", "portal",
    "credential", "suspend", "validate", "payment", "crypto", "token"
]

POPULAR_BRANDS = [
    "google", "microsoft", "apple", "amazon", "paypal", "netflix",
    "facebook", "instagram", "twitter", "linkedin", "github", "chase",
    "wellsfargo", "bankofamerica", "binance", "coinbase", "dropbox",
    "spotify", "whatsapp", "telegram", "adobe", "salesforce"
]

HOMOGLYPH_MAP = {
    '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
    '\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
    '\u0458': 'j', '\u0455': 's', '\u0457': 'i'
}

def calculate_shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string (higher = more pseudo-random / DGA)."""
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1
    length = len(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in freq.values())
    return round(entropy, 3)

def levenshtein_distance(s1: str, s2: str) -> int:
    """Compute classic Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]

def analyze_url_threats(raw_input: str) -> Dict[str, Any]:
    """
    Perform deep heuristic analysis on target URL / domain.
    Returns calculated threat metrics, security score, and detected findings.
    """
    raw_input = raw_input.strip()
    if not raw_input:
        raw_input = "example.com"
        
    if not (raw_input.startswith("http://") or raw_input.startswith("https://")):
        normalized_url = "https://" + raw_input
    else:
        normalized_url = raw_input

    parsed = urlparse(normalized_url)
    hostname = (parsed.hostname or raw_input).lower()
    path = parsed.path.lower()
    query = parsed.query.lower()
    full_target = normalized_url.lower()

    findings: List[Dict[str, Any]] = []
    penalty_score = 0
    metrics: Dict[str, Any] = {}

    # 1. IP Address as Hostname
    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname))
    metrics["is_ip_address"] = is_ip
    if is_ip:
        penalty_score += 35
        findings.append({
            "advisory_id": "ADV-SEC-IP-HOST",
            "title": "Direct IP Address Hostname in URL",
            "category": "Domain & Phishing",
            "severity": "HIGH",
            "cvss_score": 7.0,
            "description": f"Target hostname '{hostname}' is a raw IP address without domain identity.",
            "impact": "Commonly utilized in phishing infrastructure, bypassing domain reputation feeds."
        })

    # 2. Punycode & IDN Homograph Detection
    punycode_detected = "xn--" in hostname or any(c in hostname for c in HOMOGLYPH_MAP)
    metrics["punycode_detected"] = punycode_detected
    if punycode_detected:
        penalty_score += 40
        findings.append({
            "advisory_id": "ADV-SEC-PHISH-HOMOGRAPH",
            "title": "Potential IDN Homograph / Punycode Attack Surface",
            "category": "Domain & Phishing",
            "severity": "CRITICAL",
            "cvss_score": 8.1,
            "description": f"Domain '{hostname}' contains internationalized Punycode or look-alike Cyrillic/Greek characters.",
            "impact": "Deceives victims into confusing rogue look-alike domain with authentic brand."
        })

    # 3. Domain Shannon Entropy (DGA / Botnet detection)
    # Strip TLD for entropy calculation
    domain_body = hostname.split(".")[0] if "." in hostname else hostname
    entropy = calculate_shannon_entropy(domain_body)
    metrics["shannon_entropy"] = entropy
    metrics["domain_body"] = domain_body

    if entropy > 3.85 and len(domain_body) >= 8:
        penalty_score += 30
        findings.append({
            "advisory_id": "ADV-SEC-PHISH-KEYWORDS",
            "title": f"High Shannon Entropy ({entropy}) Detected (Potential DGA Domain)",
            "category": "Domain & Phishing",
            "severity": "HIGH",
            "cvss_score": 7.8,
            "description": f"Domain body '{domain_body}' has high character randomness (Shannon Entropy = {entropy}).",
            "impact": "Characteristic signature of automated Domain Generation Algorithms (DGA) used in malware C2 and ephemeral phishing."
        })

    # 4. High Risk TLD Analysis
    tld = hostname.split(".")[-1] if "." in hostname else ""
    metrics["tld"] = tld
    if tld in HIGH_RISK_TLDS:
        penalty_score += 20
        findings.append({
            "advisory_id": "ADV-SEC-PHISH-KEYWORDS",
            "title": f"High-Risk TLD (.{tld}) Associated with Elevated Abuse",
            "category": "Domain & Phishing",
            "severity": "MEDIUM",
            "cvss_score": 5.8,
            "description": f"The top-level domain '.{tld}' has historically elevated rates of spam, malware, and rogue phishing hosting.",
            "impact": "Increases domain threat profile according to global threat intelligence databases."
        })

    # 5. Phishing Keyword Hunting
    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full_target]
    metrics["matched_keywords"] = matched_keywords
    if len(matched_keywords) >= 2 or (len(matched_keywords) == 1 and ("login" in matched_keywords or "banking" in matched_keywords or "verify" in matched_keywords)):
        penalty_score += min(30, len(matched_keywords) * 15)
        findings.append({
            "advisory_id": "ADV-SEC-PHISH-KEYWORDS",
            "title": f"Phishing Keywords Detected: {', '.join(matched_keywords[:4])}",
            "category": "Domain & Phishing",
            "severity": "HIGH",
            "cvss_score": 7.5,
            "description": f"URL contains sensitive authentication/finance keywords: {', '.join(matched_keywords)}.",
            "impact": "Commonly deployed in credential harvesting templates and deceptive URLs."
        })

    # 6. Brand Spoofing / Typosquatting Checks
    spoofed_brands = []
    for brand in POPULAR_BRANDS:
        # Check if brand appears in hostname but is not the exact official domain
        if brand in hostname:
            parts = hostname.split(".")
            # If domain isn't simply brand.com, brand.org, etc.
            if not (len(parts) >= 2 and parts[-2] == brand):
                spoofed_brands.append(brand)
        else:
            # Check Levenshtein typo distance
            if len(domain_body) >= 5 and 0 < levenshtein_distance(domain_body, brand) <= 1:
                spoofed_brands.append(f"{brand} (Typosquatting edit-distance 1)")

    metrics["spoofed_brands"] = spoofed_brands
    if spoofed_brands:
        penalty_score += 35
        findings.append({
            "advisory_id": "ADV-SEC-PHISH-KEYWORDS",
            "title": f"Brand Impersonation / Typosquatting Indicator: {', '.join(spoofed_brands)}",
            "category": "Domain & Phishing",
            "severity": "CRITICAL",
            "cvss_score": 8.4,
            "description": f"Hostname '{hostname}' mimics prominent brand name(s): {', '.join(spoofed_brands)}.",
            "impact": "Severe social engineering vector tricking users into revealing authentication tokens."
        })

    # 7. Structural Anomalies (Hyphen count, Subdomain depth)
    hyphen_count = hostname.count("-")
    subdomain_parts = hostname.split(".")
    subdomain_depth = max(0, len(subdomain_parts) - 2)
    metrics["hyphen_count"] = hyphen_count
    metrics["subdomain_depth"] = subdomain_depth

    if hyphen_count >= 3:
        penalty_score += 15
        findings.append({
            "advisory_id": "ADV-SEC-PHISH-KEYWORDS",
            "title": f"Excessive Hyphenation ({hyphen_count} hyphens) in Domain",
            "category": "Domain & Phishing",
            "severity": "LOW",
            "cvss_score": 3.9,
            "description": "Legitimate enterprise services rarely string together 3 or more hyphens in domain names.",
            "impact": "Used to construct misleading brand-spoofed subdomains."
        })

    if subdomain_depth >= 3:
        penalty_score += 15
        findings.append({
            "advisory_id": "ADV-SEC-PHISH-KEYWORDS",
            "title": f"Deep Subdomain Structure ({subdomain_depth} levels)",
            "category": "Domain & Phishing",
            "severity": "LOW",
            "cvss_score": 3.5,
            "description": f"Domain exhibits deep hierarchy ({subdomain_depth} subdomains), often seen in phishing kits.",
            "impact": "Masks the true apex registration domain in mobile browser address bars."
        })

    # Calculate final score (0 to 100)
    url_score = max(5, 100 - penalty_score)

    return {
        "score": url_score,
        "metrics": metrics,
        "findings": findings,
        "normalized_url": normalized_url,
        "hostname": hostname
    }
