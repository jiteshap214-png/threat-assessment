# Web-Based Digital Threat Assessment and Security Advisory System

![System Status](https://img.shields.io/badge/Security_SOC-Active-00f0ff?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3.8+-3776ab?style=for-the-badge&logo=python&logoColor=white)
![Framework](https://img.shields.io/badge/Architecture-Zero--Dependency_REST_API-10b981?style=for-the-badge)
![Compliance](https://img.shields.io/badge/Standards-NIST_CSF_%7C_OWASP_Top_10_%7C_CIS-orange?style=for-the-badge)

A modern, full-featured **Web-Based Digital Threat Assessment and Security Advisory System** engineered to provide automated, multi-vector external attack surface scanning, lexical phishing heuristic analysis, SSL/TLS cryptographic inspection, and dynamic NIST/OWASP-aligned remediation advisories with copyable multi-platform code snippets.

---

## 🛡️ Key System Capabilities

### 1. Multi-Vector Threat Assessment Engine
* **HTTP Security Headers Audit:** Verifies vital browser defenses against OWASP recommendations:
  * `Strict-Transport-Security` (HSTS) - max-age, subdomains, and preload verification.
  * `Content-Security-Policy` (CSP) - evaluates script sources, `unsafe-inline`, and object restrictions.
  * `X-Frame-Options` - clickjacking defense verification.
  * `X-Content-Type-Options` - MIME-sniffing prevention.
  * `Referrer-Policy` & `Permissions-Policy` - data leakage and device API controls.
  * Information Leakage Banners - identifies exposed server software tokens (`Server`, `X-Powered-By`).
  * Cookie Security Flags - audits `Secure`, `HttpOnly`, and `SameSite` flags.
* **SSL/TLS Cryptographic Inspector:**
  * Protocol version detection (TLS 1.3, TLS 1.2 vs deprecated SSLv3, TLS 1.0, 1.1).
  * Cipher suite analysis, key exchange verification, and Perfect Forward Secrecy (PFS).
  * X.509 Certificate validity countdown, CA issuer verification, and expiration warnings.
* **Lexical Phishing & Shannon Entropy Heuristics:**
  * **Shannon Entropy Analysis:** $H(X) = -\sum P(x) \log_2 P(x)$ to detect pseudo-random Domain Generation Algorithms (DGA) used in malware C2.
  * **Punycode & IDN Homograph Attack Detection:** Uncovers internationalized look-alike characters (e.g. Cyrillic `а` mimicking Latin `a`).
  * **Direct IP Hostname Flagging:** Identifies raw IP addresses in URLs that bypass standard DNS trust controls.
  * **Brand Spoofing & Typosquatting:** Calculates Levenshtein string edit distances against prominent enterprise and banking domains.
  * **High-Risk TLD & Lexical Token Evaluation:** Inspects suspicious TLDs (`.xyz`, `.tk`, `.top`) and authentication keywords (`login`, `verify`, `banking`, `recover`).
* **DNS & Mail Authentication Verification:**
  * Audits SPF (Sender Policy Framework) and DMARC policies (`p=reject`, `p=quarantine`, `p=none`) to defend against executive email spoofing.
* **Password Strength & Credential Hygiene Analyzer (NIST SP 800-63B):**
  * **Information Theory Entropy Meter:** Computes bit-level password entropy $E = L \times \log_2(R)$ adjusted for repetitive characters.
  * **Attacker Crack-Time Simulator:** Estimates cracking time across 4 attack tiers: fast GPU clusters (100 Billion guesses/sec), slow salted KDFs (Argon2/Bcrypt), unthrottled API brute-force, and throttled online login.
  * **Vulnerability Heuristics:** Detects top breached dictionary words, sequential keyboard walks (`qwerty`, `1234`), repeated sequences, and 4-digit date/year padding.
  * **NIST SP 800-63B Compliance Checklist:** Validates length, breach list resistance, character variety, and entropy threshold.
  * **Built-in Cryptographic Password Generator:** Generates high-entropy random passphrases (10-48 characters).

### 2. Intelligent Security Advisory & Remediation Engine
* Dynamically synthesizes actionable cybersecurity advisories for every identified vulnerability.
* Maps findings directly to **NIST Cybersecurity Framework (CSF)**, **OWASP Top 10 (2021)**, and **MITRE Common Weakness Enumeration (CWE)**.
* Provides ready-to-deploy, copyable configuration snippets across 6 production web servers and application runtimes:
  * **Nginx** (`nginx.conf` directives)
  * **Apache HTTP Server** (`.htaccess` / `httpd.conf`)
  * **Caddy Server** (`Caddyfile`)
  * **Cloudflare** (WAF Transform Rules & Security settings)
  * **Node.js** (Express / Helmet.js middleware)
  * **Python** (Flask / WSGI security hooks)

### 3. Cyber-SOC Glassmorphic User Interface
* **Real-Time Scanner Telemetry:** Live animated terminal displaying step-by-step audit phases.
* **Dynamic Posture Gauge & Grading:** Animated circular SVG gauge rendering continuous security score (0–100) and letter grades (**A+**, **A**, **B**, **C**, **D**, **F**).
* **Attack Surface Radar (Spider Chart):** Visual SVG radar depicting 4 critical risk dimensions: Header Defense, Transport Security, URL Integrity, and DNS Posture.
* **Interactive Advisory Library:** Searchable catalog of security benchmarks and CVE remediation guides.
* **Historical Audit Tracking (SQLite):** Persistent scan history, metric comparisons, and delta analysis.
* **One-Click Executive Reporting:** Generate printable HTML security reports and SIEM-ready JSON exports.

---

## 📐 System Architecture

```mermaid
flowchart TD
    User([Security Analyst / User]) -->|Enters URL / Domain| UI[Web Browser Interface]
    
    subgraph Frontend [Presentation Layer - SOC Dashboard]
        UI --> ScannerBar[Target Input & Presets]
        UI --> Gauge[SVG Posture Score Gauge]
        UI --> Radar[SVG Attack Surface Radar]
        UI --> AdvisoryCards[Advisories & Code Switcher]
    end

    subgraph Backend [Application & Assessment Engine - Python]
        Server[Threaded HTTP & REST API Server]
        ThreatEngine[Unified Threat Engine]
        
        subgraph Scanners [Assessment Vectors]
            HeaderScan[HTTP Security Headers Scanner]
            SSLScan[SSL/TLS Cryptographic Inspector]
            URLScan[Shannon Entropy & Phishing Heuristics]
            DNSScan[DNS & SPF / DMARC Evaluator]
        end

        AdvisoryDB[(Advisory & Mitigation Catalog)]
        SQLite[(threat_assessment.db)]
    end

    ScannerBar -->|POST /api/assess| Server
    Server --> ThreatEngine
    ThreatEngine --> HeaderScan
    ThreatEngine --> SSLScan
    ThreatEngine --> URLScan
    ThreatEngine --> DNSScan
    
    HeaderScan & SSLScan & URLScan & DNSScan --> ThreatEngine
    ThreatEngine -->|Correlate CWE / NIST / OWASP| AdvisoryDB
    ThreatEngine -->|Persist Scan Record| SQLite
    
    Server -->|Return Unified Assessment JSON| UI
    Server -->|GET /api/report/:id| ExecReport[Printable Executive HTML Report]
```

---

## 📂 Project Structure

```
lucid-brahmagupta/
├── app.py                      # Multi-threaded HTTP server & RESTful API router
├── database.py                 # SQLite database models, persistence, and audit logging
├── advisory_db.py              # Knowledge base of security advisories, CVSS & code snippets
├── test_system.py              # Automated test suite (scanners, scoring, DB, API)
├── run.bat                     # Windows one-click application launcher
├── README.md                   # System documentation & technical reference
├── scanner/                    # Core assessment engine modules
│   ├── __init__.py
│   ├── url_heuristics.py       # Shannon entropy, Punycode, Typosquatting, TLD checks
│   ├── header_scanner.py       # OWASP HTTP security headers audit
│   ├── ssl_scanner.py          # TLS protocol versions, ciphers, certificate expiry
│   ├── dns_scanner.py          # SPF, DMARC, DNS record resolution
│   └── threat_engine.py        # Composite scoring, grade assignment, advisory synthesis
└── static/                     # Frontend web application assets
    ├── index.html              # Single-page SOC application interface
    ├── css/
    │   └── style.css           # Modern Cyber-SOC dark mode & glassmorphic styling
    └── js/
        └── app.js              # State management, SVG charts, live telemetry, REST client
```

---

## 🚀 Quick Start Guide

### Prerequisites
* **Python 3.8+** (Zero external dependencies required; uses Python's robust standard library).

### Launching the System

#### Option 1: One-Click Windows Launcher
Double-click `run.bat` or run in terminal:
```cmd
run.bat
```

#### Option 2: Python Command Line
```powershell
python app.py 8080
```

The system will start and be accessible at:
👉 **`http://127.0.0.1:8080`**

---

## 🧪 Running the Automated Test Suite

To verify all scanner algorithms, entropy calculations, database operations, and report generation:

```powershell
python test_system.py
```

Expected output:
```
..........
----------------------------------------------------------------------
Ran 10 tests in 0.071s

OK
```

---

## 🔌 RESTful API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/assess` | Run a new threat assessment (`{"target": "url", "mode": "auto"}`) |
| `POST` | `/api/check-password` | Audit password strength, entropy & NIST 800-63B compliance (`{"password": "..."}`) |
| `GET` | `/api/assessments` | Retrieve list of historical assessment records |
| `GET` | `/api/assessments/:id` | Fetch full detailed assessment findings and vector breakdown |
| `DELETE` | `/api/assessments/:id` | Remove a historical assessment record |
| `GET` | `/api/advisories` | Query threat intelligence advisory catalog (supports `?search=` and `?category=`) |
| `GET` | `/api/advisories/:id` | Retrieve single advisory with all multi-platform code snippets |
| `GET` | `/api/stats` | Retrieve dashboard metrics (total audits, average score, distribution) |
| `GET` | `/api/report/:id` | Render executive printable HTML assessment report |
| `GET` | `/api/report/:id/json`| Export SIEM-compatible JSON report |

---

## 🎯 Scoring & Grading Methodology

The system computes an overall security posture score between **0 and 100** using a weighted composite formula:

$$\text{Overall Score} = 0.30 \times S_{\text{Headers}} + 0.25 \times S_{\text{TLS}} + 0.25 \times S_{\text{URL}} + 0.20 \times S_{\text{DNS}}$$

### Letter Grade Mapping
* **Grade A+ (95 – 100):** State-of-the-art hardening; modern TLS 1.3, strict CSP, HSTS preload, enforced DMARC `p=reject`.
* **Grade A (85 – 94):** Strong security posture; minor policy optimizations recommended.
* **Grade B (70 – 84):** Acceptable security; missing some browser isolation controls (e.g. Permissions-Policy, Referrer-Policy).
* **Grade C (55 – 69):** Moderate exposure; lacking clickjacking or strict transport defenses.
* **Grade D (40 – 54):** Substantial vulnerability surface; missing HSTS, CSP, and information disclosure banners active.
* **Grade F (< 40):** Critical danger; deprecated protocols (SSLv3/TLS 1.0), known phishing heuristics, or active brand spoofing.

---

## 📄 License
Academic and Educational Open Source License. Designed for cybersecurity coursework, defense research, and enterprise infrastructure evaluation.
