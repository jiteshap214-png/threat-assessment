"""
Password Strength & Credential Hygiene Analyzer
Evaluates information entropy, crack-time estimates, dictionary weaknesses,
keyboard patterns, and NIST SP 800-63B Digital Identity compliance.
"""

import math
import re
from typing import Dict, Any, List

# Common weak passwords and predictable roots
COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "qwerty", "12345",
    "1234", "password123", "admin", "welcome", "login", "iloveyou",
    "secret", "abc123", "password1", "admin123", "letmein", "monkey",
    "dragon", "master", "football", "baseball", "access", "default",
    "shadow", "trustno1", "superman", "jordan", "harley", "rookie",
    "hunter2", "charlie", "killer", "andrew", "cookie", "sunshine"
}

KEYBOARD_PATTERNS = [
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "1234567890", "0987654321", "poiuytrewq", "lkjhgfdsa", "mnbvcxz"
]

def calculate_password_entropy(password: str) -> float:
    """
    Calculate NIST / Information Theory password entropy in bits.
    Formula: E = L * log2(R), adjusted for character space and repetitive patterns.
    """
    if not password:
        return 0.0

    length = len(password)
    pool_size = 0

    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 33

    if pool_size == 0:
        return 0.0

    raw_entropy = length * math.log2(pool_size)

    # Penalties for repetitive characters
    unique_chars = len(set(password))
    repetition_ratio = unique_chars / length
    adjusted_entropy = raw_entropy * (0.5 + 0.5 * repetition_ratio)

    # Penalty for common lowercase patterns
    if password.lower() in COMMON_PASSWORDS:
        adjusted_entropy = min(adjusted_entropy, 15.0)

    return round(adjusted_entropy, 1)

def format_time_duration(seconds: float) -> str:
    """Format seconds into human readable crack time."""
    if seconds < 0.001:
        return "Instant (< 1 ms)"
    elif seconds < 1:
        return f"{int(seconds * 1000)} milliseconds"
    elif seconds < 60:
        return f"{int(seconds)} seconds"
    elif seconds < 3600:
        return f"{int(seconds / 60)} minutes"
    elif seconds < 86400:
        return f"{int(seconds / 3600)} hours"
    elif seconds < 31536000:
        return f"{int(seconds / 86400)} days"
    elif seconds < 31536000 * 100:
        return f"{int(seconds / 31536000)} years"
    elif seconds < 31536000 * 1000000:
        return f"{int(seconds / (31536000 * 1000))} thousand years"
    elif seconds < 31536000 * 1000000000:
        return f"{int(seconds / (31536000 * 1000000))} million years"
    else:
        return "Centuries (Computationally Infeasible)"

def estimate_crack_times(entropy_bits: float) -> Dict[str, str]:
    """
    Estimate time to crack based on entropy across 4 attacker capabilities:
    1. Online attack throttled (100 guesses/sec)
    2. Online attack unthrottled (10,000 guesses/sec)
    3. Offline slow hash (bcrypt / argon2: 10,000 guesses/sec)
    4. Offline fast hash (MD5 / SHA-1 GPU cluster: 100 billion guesses/sec)
    """
    # Number of guesses needed on average (50% probability): 2^(E-1)
    combinations = 2 ** max(1, min(entropy_bits, 120))

    return {
        "online_throttled": format_time_duration(combinations / 100),
        "online_unthrottled": format_time_duration(combinations / 10000),
        "offline_slow_hash": format_time_duration(combinations / 10000),
        "offline_fast_gpu": format_time_duration(combinations / 100000000000)
    }

def analyze_password(password: str) -> Dict[str, Any]:
    """
    Perform deep security assessment of candidate password.
    Returns score (0-100), rating, crack estimates, NIST compliance, and advisories.
    """
    if not password:
        return {
            "score": 0,
            "rating": "EMPTY",
            "entropy_bits": 0,
            "crack_times": estimate_crack_times(0),
            "nist_compliance": False,
            "checklist": [],
            "warnings": ["No password provided"],
            "suggestions": ["Enter a passphrase of at least 12-16 characters."]
        }

    length = len(password)
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    entropy = calculate_password_entropy(password)
    crack_times = estimate_crack_times(entropy)

    warnings: List[str] = []
    suggestions: List[str] = []

    # 1. Common dictionary word check
    clean_pw = re.sub(r"[^a-zA-Z]", "", password).lower()
    is_common = (password.lower() in COMMON_PASSWORDS) or (clean_pw in COMMON_PASSWORDS and len(clean_pw) >= 4)
    if is_common:
        warnings.append("Matches a commonly breached password or common dictionary word.")
        suggestions.append("Avoid common words, names, or predictable substitutions.")

    # 2. Sequential patterns check (e.g. 1234, abcd)
    has_sequence = False
    for i in range(len(password) - 2):
        chunk = password[i:i+3].lower()
        for pat in KEYBOARD_PATTERNS:
            if chunk in pat:
                has_sequence = True
                break
    if has_sequence:
        warnings.append("Contains sequential keyboard patterns (e.g. '123', 'abc', 'qwe').")
        suggestions.append("Avoid keyboard sequences and linear patterns.")

    # 3. Repeated characters check (e.g. aaaa, 1111)
    if re.search(r"(.)\1{2,}", password):
        warnings.append("Contains 3 or more repeated characters in sequence.")
        suggestions.append("Do not repeat identical consecutive characters.")

    # 4. Length checks
    if length < 8:
        warnings.append(f"Too short ({length} characters). Minimum recommended is 12+ characters.")
        suggestions.append("Increase length: Length provides exponential protection over complexity.")
    elif length < 12:
        suggestions.append("Consider extending to 14-16 characters for enterprise resistance against GPU clusters.")

    # 5. Date / Year padding check (e.g. Password2024!)
    if re.search(r"(19\d\d|20[0-2]\d)", password):
        warnings.append("Appears to contain a 4-digit year (e.g. 1990-2029), a primary pattern tested in dictionary masks.")

    # Calculate overall score (0 to 100)
    # Base score on length and entropy
    raw_score = 0
    raw_score += min(length * 5, 45)  # Up to 45 pts for length (9 chars = 45)
    raw_score += (has_lower + has_upper + has_digit + has_symbol) * 8  # Up to 32 pts for diversity
    raw_score += min(int(entropy / 2), 25)  # Up to 25 pts for entropy

    # Penalties
    if is_common:
        raw_score = min(raw_score, 18)
    if has_sequence:
        raw_score = max(5, raw_score - 20)
    if length < 8:
        raw_score = min(raw_score, 25)

    score = max(5, min(100, raw_score))

    # Rating categorization
    if score >= 90 and length >= 14:
        rating = "VERY STRONG (Hardened Enterprise)"
        rating_class = "very-strong"
    elif score >= 75:
        rating = "STRONG"
        rating_class = "strong"
    elif score >= 50:
        rating = "FAIR (Moderate Risk)"
        rating_class = "fair"
    elif score >= 25:
        rating = "WEAK (High Risk)"
        rating_class = "weak"
    else:
        rating = "CRITICAL (Instantly Crackable)"
        rating_class = "critical"

    # NIST SP 800-63B Compliance Checklist
    # NIST SP 800-63B highlights:
    # - Length at least 8 chars (15+ for privileged accounts)
    # - Checks against compromised/dictionary passwords
    # - No mandatory arbitrary character composition rules
    nist_checks = [
        {
            "criterion": "Length (>= 8 characters)",
            "passed": length >= 8,
            "detail": f"Current length is {length} characters."
        },
        {
            "criterion": "Compromised Dictionary & Common Word Defense",
            "passed": not is_common,
            "detail": "Password does not match top known breached words." if not is_common else "Matches common dictionary word list."
        },
        {
            "criterion": "Resistant to Keyboard Walks & Repetitions",
            "passed": not has_sequence and not bool(re.search(r"(.)\1{2,}", password)),
            "detail": "No repetitive patterns detected." if not has_sequence else "Predictable sequential pattern identified."
        },
        {
            "criterion": "High Entropy (>= 60 bits for modern safety)",
            "passed": entropy >= 60.0,
            "detail": f"Measured information entropy: {entropy} bits."
        }
    ]

    nist_compliant = all(c["passed"] for c in nist_checks)

    return {
        "score": score,
        "rating": rating,
        "rating_class": rating_class,
        "length": length,
        "entropy_bits": entropy,
        "character_types": {
            "lowercase": has_lower,
            "uppercase": has_upper,
            "digits": has_digit,
            "symbols": has_symbol
        },
        "crack_times": crack_times,
        "nist_compliance": nist_compliant,
        "checklist": nist_checks,
        "warnings": warnings,
        "suggestions": suggestions
    }
