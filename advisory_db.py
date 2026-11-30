"""
Security Advisory & Vulnerability Knowledge Base
Provides standardized cybersecurity advisories, CVSS scoring, NIST/OWASP mappings,
and multi-platform remediation code snippets.
"""

from typing import Dict, Any, List

ADVISORY_CATALOG: Dict[str, Dict[str, Any]] = {
    "ADV-SEC-HSTS-MISSING": {
        "id": "ADV-SEC-HSTS-MISSING",
        "title": "Missing HTTP Strict Transport Security (HSTS) Header",
        "category": "Transport Security",
        "severity": "HIGH",
        "cvss_score": 7.4,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cwe_id": "CWE-319: Cleartext Transmission of Sensitive Information",
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "nist_framework": "PR.DS-2: Data-in-transit is protected",
        "description": (
            "The web server does not enforce encrypted connections using HTTP Strict Transport "
            "Security (HSTS). Without HSTS, user agents may initially establish unencrypted HTTP connections, "
            "leaving communications vulnerable to SSL-stripping, Man-in-the-Middle (MITM) attacks, and credential theft."
        ),
        "impact": "Attackers on shared networks (e.g., public Wi-Fi) can intercept and tamper with unencrypted HTTP traffic.",
        "remediation_summary": "Enforce HTTPS by sending the Strict-Transport-Security header with a minimum max-age of 1 year (31536000 seconds), including subdomains and preload consent.",
        "remediation_code": {
            "nginx": "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;",
            "apache": "Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\"",
            "caddy": "header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\"",
            "cloudflare": "SSL/TLS > Edge Certificates > Enable 'HTTP Strict Transport Security (HSTS)', Max-Age: 12 months, Include Subdomains, Preload.",
            "nodejs": "const helmet = require('helmet');\napp.use(helmet.hsts({\n  maxAge: 31536000,\n  includeSubDomains: true,\n  preload: true\n}));",
            "python_flask": "@app.after_request\ndef add_security_headers(response):\n    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains; preload'\n    return response"
        }
    },
    "ADV-SEC-CSP-MISSING": {
        "id": "ADV-SEC-CSP-MISSING",
        "title": "Missing or Inadequate Content Security Policy (CSP)",
        "category": "Browser Security",
        "severity": "HIGH",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "cwe_id": "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
        "owasp_category": "A03:2021 - Injection",
        "nist_framework": "PR.IP-1: Baseline configuration of systems is created and maintained",
        "description": (
            "Content-Security-Policy (CSP) header is either absent or poorly configured (allowing unsafe-inline, unsafe-eval, or wildcards). "
            "CSP provides defense-in-depth against Cross-Site Scripting (XSS), clickjacking, and malicious data injection."
        ),
        "impact": "Exploitation of XSS vulnerabilities can lead to session hijacking, defacement, and unauthorized API execution.",
        "remediation_summary": "Define a strict Content Security Policy restricting script, style, and object execution to verified origins or cryptographic nonces.",
        "remediation_code": {
            "nginx": "add_header Content-Security-Policy \"default-src 'self'; script-src 'self' 'nonce-RANDOM'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' https: data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';\" always;",
            "apache": "Header always set Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self';\"",
            "caddy": "header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none';\"",
            "cloudflare": "Rules > Transform Rules > Modify Response Header > Set 'Content-Security-Policy' = 'default-src \\'self\\'; script-src \\'self\\'; object-src \\'none\\';'",
            "nodejs": "const helmet = require('helmet');\napp.use(helmet.contentSecurityPolicy({\n  directives: {\n    defaultSrc: [\"'self'\"],\n    scriptSrc: [\"'self'\"],\n    objectSrc: [\"'none'\"],\n    upgradeInsecureRequests: [],\n  }\n}));",
            "python_flask": "@app.after_request\ndef set_csp(response):\n    response.headers['Content-Security-Policy'] = \"default-src 'self'; script-src 'self'; object-src 'none';\"\n    return response"
        }
    },
    "ADV-SEC-X-FRAME-OPTIONS": {
        "id": "ADV-SEC-X-FRAME-OPTIONS",
        "title": "Missing Clickjacking Defense (X-Frame-Options Header)",
        "category": "Browser Security",
        "severity": "MEDIUM",
        "cvss_score": 5.3,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "cwe_id": "CWE-1021: Improper Restriction of Rendered UI Layers or Frames",
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "nist_framework": "PR.PT-4: Network communications are modeled and protected",
        "description": (
            "The X-Frame-Options or CSP frame-ancestors directive is missing. This permits malicious websites "
            "to embed the target application inside a transparent iframe, tricking authenticated users into clicking sensitive buttons (Clickjacking/UI Redressing)."
        ),
        "impact": "Unintentional clicks and state-changing actions performed on behalf of authenticated victims.",
        "remediation_summary": "Configure X-Frame-Options to DENY or SAMEORIGIN, or employ the Content-Security-Policy frame-ancestors 'none' directive.",
        "remediation_code": {
            "nginx": "add_header X-Frame-Options \"DENY\" always;",
            "apache": "Header always set X-Frame-Options \"DENY\"",
            "caddy": "header X-Frame-Options \"DENY\"",
            "cloudflare": "Modify Response Header > Set 'X-Frame-Options' = 'DENY'",
            "nodejs": "app.use(helmet.frameguard({ action: 'deny' }));",
            "python_flask": "@app.after_request\ndef set_xframe(resp):\n    resp.headers['X-Frame-Options'] = 'DENY'\n    return resp"
        }
    },
    "ADV-SEC-X-CONTENT-TYPE": {
        "id": "ADV-SEC-X-CONTENT-TYPE",
        "title": "MIME-Type Sniffing Protection Absent (X-Content-Type-Options)",
        "category": "Browser Security",
        "severity": "LOW",
        "cvss_score": 3.7,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "cwe_id": "CWE-79: Cross-site Scripting via MIME Sniffing",
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "nist_framework": "PR.IP-1: System configuration integrity",
        "description": (
            "The X-Content-Type-Options: nosniff header instructs browsers to strictly adhere to the MIME type specified "
            "in the Content-Type header. When missing, legacy or opportunistic browsers may interpret user-uploaded files (like images or text) as executable HTML/JavaScript."
        ),
        "impact": "Drive-by XSS execution when untrusted uploads are rendered by the client browser.",
        "remediation_summary": "Transmit the X-Content-Type-Options header with value 'nosniff' on all HTTP responses.",
        "remediation_code": {
            "nginx": "add_header X-Content-Type-Options \"nosniff\" always;",
            "apache": "Header always set X-Content-Type-Options \"nosniff\"",
            "caddy": "header X-Content-Type-Options \"nosniff\"",
            "cloudflare": "Modify Response Header > Set 'X-Content-Type-Options' = 'nosniff'",
            "nodejs": "app.use(helmet.noSniff());",
            "python_flask": "@app.after_request\ndef set_nosniff(resp):\n    resp.headers['X-Content-Type-Options'] = 'nosniff'\n    return resp"
        }
    },
    "ADV-SEC-REFERRER-POLICY": {
        "id": "ADV-SEC-REFERRER-POLICY",
        "title": "Permissive or Missing Referrer-Policy Header",
        "category": "Information Disclosure",
        "severity": "LOW",
        "cvss_score": 3.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cwe_id": "CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
        "owasp_category": "A01:2021 - Broken Access Control",
        "nist_framework": "PR.DS-5: Protections against data leaks are implemented",
        "description": (
            "Without a restrictive Referrer-Policy, sensitive URLs containing session tokens, reset keys, "
            "or internal identifiers can leak to external third-party sites via the HTTP Referer header."
        ),
        "impact": "Sensitive data or tokens in URLs inadvertently exposed to external analytics, CDN, or third-party links.",
        "remediation_summary": "Set Referrer-Policy to 'strict-origin-when-cross-origin' or 'no-referrer'.",
        "remediation_code": {
            "nginx": "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
            "apache": "Header always set Referrer-Policy \"strict-origin-when-cross-origin\"",
            "caddy": "header Referrer-Policy \"strict-origin-when-cross-origin\"",
            "cloudflare": "Modify Response Header > Set 'Referrer-Policy' = 'strict-origin-when-cross-origin'",
            "nodejs": "app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }));",
            "python_flask": "@app.after_request\ndef set_ref_policy(resp):\n    resp.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'\n    return resp"
        }
    },
    "ADV-SEC-SERVER-BANNER": {
        "id": "ADV-SEC-SERVER-BANNER",
        "title": "Server Banner Information Disclosure",
        "category": "Information Disclosure",
        "severity": "LOW",
        "cvss_score": 2.6,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cwe_id": "CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "nist_framework": "PR.PT-3: The principle of least functionality is applied",
        "description": (
            "The server exposes exact software packages and versions via 'Server' or 'X-Powered-By' headers "
            "(e.g., Apache/2.4.41, PHP/7.4.3, Express). Attackers use these banners to map targeted CVE exploits."
        ),
        "impact": "Assists adversaries in rapid reconnaissance and automated vulnerability scanning.",
        "remediation_summary": "Disable server signature tokens and strip X-Powered-By headers.",
        "remediation_code": {
            "nginx": "# In http or server block:\nserver_tokens off;\nmore_clear_headers Server;",
            "apache": "# In httpd.conf or apache2.conf:\nServerTokens Prod\nServerSignature Off",
            "caddy": "header -Server",
            "cloudflare": "Rules > Transform Rules > Remove Response Header 'Server'",
            "nodejs": "app.disable('x-powered-by');",
            "python_flask": "@app.after_request\ndef remove_server_header(resp):\n    resp.headers.pop('Server', None)\n    resp.headers.pop('X-Powered-By', None)\n    return resp"
        }
    },
    "ADV-SEC-PERMISSIONS-POLICY": {
        "id": "ADV-SEC-PERMISSIONS-POLICY",
        "title": "Missing Permissions-Policy (Feature-Policy) Header",
        "category": "Browser Security",
        "severity": "LOW",
        "cvss_score": 2.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "cwe_id": "CWE-693: Protection Mechanism Failure",
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "nist_framework": "PR.AC-3: Remote access is managed and controlled",
        "description": (
            "The Permissions-Policy header allows web developers to explicitly restrict browser features "
            "such as camera, microphone, geolocation, and payment APIs. Without it, embedded third-party scripts may access sensitive hardware APIs."
        ),
        "impact": "Unrestricted browser API utilization by malicious or compromised third-party scripts.",
        "remediation_summary": "Explicitly disable unneeded device APIs using the Permissions-Policy header.",
        "remediation_code": {
            "nginx": "add_header Permissions-Policy \"geolocation=(), camera=(), microphone=(), payment=()\" always;",
            "apache": "Header always set Permissions-Policy \"geolocation=(), camera=(), microphone=(), payment=()\"",
            "caddy": "header Permissions-Policy \"geolocation=(), camera=(), microphone=(), payment=()\"",
            "cloudflare": "Set 'Permissions-Policy' = 'geolocation=(), camera=(), microphone=(), payment=()'",
            "nodejs": "app.use(helmet.permittedCrossDomainPolicies());",
            "python_flask": "@app.after_request\ndef set_perm_policy(resp):\n    resp.headers['Permissions-Policy'] = 'geolocation=(), camera=(), microphone=(), payment=()'\n    return resp"
        }
    },
    "ADV-SEC-COOKIE-FLAGS": {
        "id": "ADV-SEC-COOKIE-FLAGS",
        "title": "Insecure Cookie Attributes (Missing Secure, HttpOnly, SameSite)",
        "category": "Session & Identity",
        "severity": "HIGH",
        "cvss_score": 7.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
        "cwe_id": "CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
        "owasp_category": "A07:2021 - Identification and Authentication Failures",
        "nist_framework": "PR.AC-1: Identities and credentials are managed",
        "description": (
            "Session or authentication cookies are issued without vital security flags: 'Secure' (prevents cleartext transmission), "
            "'HttpOnly' (prevents client-side JavaScript access / XSS theft), and 'SameSite=Lax' or 'Strict' (defends against Cross-Site Request Forgery)."
        ),
        "impact": "Session hijacking via XSS or network eavesdropping; CSRF vulnerability enabling unauthorized actions.",
        "remediation_summary": "Configure all session cookies with 'Secure; HttpOnly; SameSite=Lax' (or Strict).",
        "remediation_code": {
            "nginx": "proxy_cookie_path / \"/; Secure; HttpOnly; SameSite=Lax\";",
            "apache": "Header edit Set-Cookie ^(.*)$ \"$1; Secure; HttpOnly; SameSite=Lax\"",
            "caddy": "header Set-Cookie \"Secure; HttpOnly; SameSite=Lax\"",
            "cloudflare": "Managed Transforms > Add security flags to session cookies.",
            "nodejs": "app.use(session({\n  cookie: { secure: true, httpOnly: true, sameSite: 'lax' }\n}));",
            "python_flask": "app.config.update(\n    SESSION_COOKIE_SECURE=True,\n    SESSION_COOKIE_HTTPONLY=True,\n    SESSION_COOKIE_SAMESITE='Lax'\n)"
        }
    },
    "ADV-SEC-TLS-OBSOLETE": {
        "id": "ADV-SEC-TLS-OBSOLETE",
        "title": "Deprecated TLS / SSL Protocol Support Detected",
        "category": "Transport Security",
        "severity": "CRITICAL",
        "cvss_score": 8.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_id": "CWE-326: Inadequate Encryption Strength",
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "nist_framework": "PR.DS-2: Data-in-transit is protected using modern cryptography",
        "description": (
            "The server supports obsolete cryptographic protocols (SSLv2, SSLv3, TLS 1.0, or TLS 1.1). "
            "These protocols suffer from known vulnerabilities including POODLE, BEAST, and SWEET32, and violate PCI-DSS compliance."
        ),
        "impact": "Adversaries can decrypt intercepted HTTPS traffic and manipulate session contents.",
        "remediation_summary": "Disable SSLv3, TLS 1.0, and TLS 1.1. Enforce TLS 1.2 and TLS 1.3 exclusively with secure cipher suites.",
        "remediation_code": {
            "nginx": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers on;\nssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384';",
            "apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLCipherSuite HIGH:!aNULL:!MD5:!3DES:!CAMELLIA:!RC4",
            "caddy": "tls {\n    protocols tls1.2 tls1.3\n}",
            "cloudflare": "SSL/TLS > Edge Certificates > Minimum TLS Version: Select 'TLS 1.2' or 'TLS 1.3'.",
            "nodejs": "const tls = require('tls');\ntls.DEFAULT_MIN_VERSION = 'TLSv1.2';",
            "python_flask": "# Run behind a hardened reverse proxy (Nginx or Caddy) enforcing TLS 1.2+"
        }
    },
    "ADV-SEC-PHISH-HOMOGRAPH": {
        "id": "ADV-SEC-PHISH-HOMOGRAPH",
        "title": "Potential IDN Homograph / Punycode Attack Surface",
        "category": "Domain & Phishing",
        "severity": "CRITICAL",
        "cvss_score": 8.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
        "cwe_id": "CWE-1007: Insufficient Visual Distinction of Homoglyphs",
        "owasp_category": "A01:2021 - Broken Access Control",
        "nist_framework": "PR.AT-1: Security awareness training and phishing defense",
        "description": (
            "The domain uses Internationalized Domain Names (IDN) with Punycode representation (e.g. xn--) or mixed character sets "
            "where non-ASCII glyphs closely imitate legitimate standard characters (e.g. Cyrillic 'а' replacing Latin 'a'). This is a primary weapon in spear-phishing."
        ),
        "impact": "Users are easily deceived into entering credentials or sensitive data on a rogue spoofed site that appears authentic.",
        "remediation_summary": "Register defensive homoglyph domains, implement DMARC and brand monitoring, and block unauthorized Punycode domains at enterprise web gateways.",
        "remediation_code": {
            "nginx": "# Block suspicious punycode domains if acting as forward proxy\nif ($host ~* ^xn--) { return 403; }",
            "apache": "RewriteEngine On\nRewriteCond %{HTTP_HOST} ^xn-- [NC]\nRewriteRule ^ - [F]",
            "caddy": "@punycode host *xn--*\nrespond @punycode \"Blocked Suspicious Host\" 403",
            "cloudflare": "Firewall Rules > Block if `http.host contains \"xn--\"` unless explicitly registered as your brand.",
            "nodejs": "// Check request host in gateway\nif (req.hostname.startsWith('xn--')) return res.status(403).send('Forbidden');",
            "python_flask": "@app.before_request\ndef block_suspicious_homoglyph():\n    if request.host.startswith('xn--'):\n        return 'Forbidden Hostname', 403"
        }
    },
    "ADV-SEC-PHISH-KEYWORDS": {
        "id": "ADV-SEC-PHISH-KEYWORDS",
        "title": "Suspicious Phishing Keywords & High Entropy Detected in URL",
        "category": "Domain & Phishing",
        "severity": "HIGH",
        "cvss_score": 7.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
        "cwe_id": "CWE-345: Insufficient Verification of Data Authenticity",
        "owasp_category": "A07:2021 - Identification and Authentication Failures",
        "nist_framework": "DE.AE-2: Analyzed events to detect potential cyber threats",
        "description": (
            "The target URL exhibits high Shannon entropy or suspicious lexical tokens commonly associated with phishing campaigns "
            "(e.g., 'verify', 'banking', 'secure-account', 'login-recovery', 'update-billing', combined with excessive hyphens or multi-level subdomains)."
        ),
        "impact": "Indicators strongly suggest deceptive social engineering or an auto-generated domain (DGA) designed to evade signature detection.",
        "remediation_summary": "Audit domain registration details, isolate target traffic in a sandbox environment, and review domain age and reputation via DNS threat feeds.",
        "remediation_code": {
            "nginx": "# Rate limit and log suspicious URI requests\nlimit_req_zone $binary_remote_addr zone=one:10m rate=10r/s;",
            "apache": "SecRule REQUEST_URI \"@(login|verify|account|banking)\" \"id:1001,phase:2,pass,log,msg:'Suspicious URI token'\"",
            "caddy": "# Log comprehensive access logs for SIEM ingestion\nlog {\n    output file /var/log/caddy/threat_access.log\n}",
            "cloudflare": "Security > WAF > Managed Rules > Enable Cloudflare Phishing Protection and Anomaly Detection.",
            "nodejs": "// Log incoming anomalous URLs to SIEM\nlogger.warn('High entropy URL encountered', { url: req.originalUrl });",
            "python_flask": "# Verify caller authenticity and sanitize request parameters"
        }
    },
    "ADV-SEC-MAIL-DMARC": {
        "id": "ADV-SEC-MAIL-DMARC",
        "title": "Missing or Inadequate DMARC Email Security Record",
        "category": "DNS & Identity",
        "severity": "MEDIUM",
        "cvss_score": 6.2,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        "cwe_id": "CWE-290: Authentication Bypass by Spoofing",
        "owasp_category": "A07:2021 - Identification and Authentication Failures",
        "nist_framework": "PR.AC-5: Network and domain integrity is maintained",
        "description": (
            "The domain lacks a strict DMARC (Domain-based Message Authentication, Reporting, and Conformance) policy or uses p=none. "
            "Without an enforced policy (p=reject or p=quarantine), threat actors can spoof email sender addresses claiming to be your organization."
        ),
        "impact": "Attackers can send credible phishing emails from your domain to your customers, employees, or business partners.",
        "remediation_summary": "Publish a TXT record for `_dmarc.yourdomain.com` specifying `v=DMARC1; p=reject; rua=mailto:dmarc-reports@yourdomain.com; pct=100`.",
        "remediation_code": {
            "dns_record": "Record: _dmarc.example.com\nType: TXT\nValue: v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com; ruf=mailto:dmarc@example.com; fo=1; pct=100",
            "spf_record": "Record: @ (example.com)\nType: TXT\nValue: v=spf1 mx include:_spf.google.com ~all",
            "cloudflare": "DNS > Add Record > Type: TXT > Name: _dmarc > Content: v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
            "aws_route53": "Create Record > Type: TXT > Name: _dmarc > Value: \"v=DMARC1; p=reject; rua=mailto:dmarc@example.com\""
        }
    },
    "ADV-SEC-IP-HOST": {
        "id": "ADV-SEC-IP-HOST",
        "title": "Direct IP Address Hostname in URL",
        "category": "Domain & Phishing",
        "severity": "HIGH",
        "cvss_score": 7.0,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
        "cwe_id": "CWE-610: Externally Controlled Reference to a Resource in Another Sphere",
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "nist_framework": "PR.PT-4: Network communication integrity",
        "description": (
            "The URL directly references a numerical IP address rather than a fully qualified domain name (FQDN). "
            "Legitimate web services almost universally utilize branded domain names with valid TLS certificates. Numerical IP URLs are standard indicators of malicious phishing sites or compromised intermediate nodes."
        ),
        "impact": "Bypasses standard DNS reputation controls and conceals actual domain ownership.",
        "remediation_summary": "Configure web servers to reject direct IP requests and require a valid FQDN in the Host header.",
        "remediation_code": {
            "nginx": "server {\n    listen 80 default_server;\n    listen 443 ssl default_server;\n    server_name _;\n    return 444; # Drop direct IP connections\n}",
            "apache": "<VirtualHost _default_:80>\n    ServerName default\n    <Location />\n        Require all denied\n    </Location>\n</VirtualHost>",
            "caddy": ":80, :443 {\n    abort\n}",
            "cloudflare": "Security > WAF > Create Rule: `http.host matches \"^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$\"` -> Action: Block",
            "nodejs": "app.use((req, res, next) => {\n  if (/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(req.hostname)) return res.status(403).send('Direct IP Forbidden');\n  next();\n});",
            "python_flask": "@app.before_request\ndef reject_ip():\n    import re\n    if re.match(r'^\\d{1,3}(\\.\\d{1,3}){3}', request.host):\n        return 'Direct IP Access Prohibited', 403"
        }
    },
    "ADV-SEC-PASSWORD-WEAK": {
        "id": "ADV-SEC-PASSWORD-WEAK",
        "title": "Low Entropy / Breachable Password Credentials",
        "category": "Identity & Credentials",
        "severity": "HIGH",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe_id": "CWE-521: Weak Password Requirements",
        "owasp_category": "A07:2021 - Identification and Authentication Failures",
        "nist_framework": "PR.AC-1: Identities and credentials are authenticated and managed",
        "description": (
            "The evaluated credential exhibits low Shannon entropy, matches top known breached passwords, "
            "or utilizes predictable sequential/keyboard patterns. Weak credentials can be cracked in seconds using offline GPU hash-cracking clusters or credential stuffing bots."
        ),
        "impact": "Account takeover, unauthorized lateral movement, and data breaches resulting from compromised user authentication.",
        "remediation_summary": "Enforce NIST SP 800-63B standards: Minimum 12-16 characters, check against known breach corpora, and enforce multi-factor authentication (MFA).",
        "remediation_code": {
            "python": "def validate_nist_password(pw: str) -> bool:\n    if len(pw) < 12:\n        raise ValueError('Password must be at least 12 characters')\n    import re\n    # Check repeated sequences\n    if re.search(r'(.)\\1{2,}', pw):\n        raise ValueError('Avoid repeating characters')\n    return True",
            "nodejs": "const validator = require('validator');\nfunction validatePassword(pw) {\n  if (!validator.isLength(pw, { min: 12 })) {\n    throw new Error('Password must be minimum 12 characters');\n  }\n  return true;\n}",
            "php": "function validatePassword($pw) {\n    if (strlen($pw) < 12) {\n        throw new Exception('Minimum length is 12 characters.');\n    }\n    return true;\n}"
        }
    },
    "ADV-SEC-PASSWORD-POLICY": {
        "id": "ADV-SEC-PASSWORD-POLICY",
        "title": "Outdated Credential Composition Rules (NIST SP 800-63B Non-Compliance)",
        "category": "Identity & Credentials",
        "severity": "MEDIUM",
        "cvss_score": 5.4,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "cwe_id": "CWE-521: Weak Password Requirements",
        "owasp_category": "A07:2021 - Identification and Authentication Failures",
        "nist_framework": "PR.AC-7: Users and devices are authenticated",
        "description": (
            "Modern authentication guidelines (NIST SP 800-63B) deprecate arbitrary periodic resets and forced symbol rules "
            "which encourage users to make minor predictable substitutions (e.g., P@ssword1!). Instead, systems must prioritize length, passphrase entropy, and breach corpus checks."
        ),
        "impact": "Users select weak, patterned passwords to circumvent arbitrary rules, reducing overall organizational resilience.",
        "remediation_summary": "Adopt modern passphrase policies, remove arbitrary 90-day resets, screen against common compromised lists, and mandate FIDO2/WebAuthn MFA.",
        "remediation_code": {
            "policy_guideline": "1. Minimum Length: 12-15 characters (passphrases recommended)\n2. Screen against breach lists (HaveIBeenPwned API / k-Anonymity)\n3. Reject repetitive characters and common keyboard walks\n4. Remove forced 90-day expiration unless a breach is suspected\n5. Implement FIDO2 WebAuthn / TOTP MFA"
        }
    }
}

def get_advisory(adv_id: str) -> Dict[str, Any]:
    """Retrieve an advisory by ID or generate a default fallback."""
    return ADVISORY_CATALOG.get(adv_id, {
        "id": adv_id,
        "title": "Security Configuration Recommendation",
        "category": "General Hardening",
        "severity": "INFORMATIONAL",
        "cvss_score": 3.0,
        "description": "General cybersecurity configuration observation.",
        "remediation_summary": "Follow industry security benchmarks (CIS, NIST, OWASP).",
        "remediation_code": {}
    })

def list_all_advisories() -> List[Dict[str, Any]]:
    """Return all catalogued security advisories."""
    return list(ADVISORY_CATALOG.values())
