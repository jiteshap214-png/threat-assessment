"""
Web-Based Digital Threat Assessment & Security Advisory System
Main Application Server (Standard Library HTTP & RESTful API)
"""

import os
import sys
import json
import mimetypes
from urllib.parse import urlparse, parse_qs
from http.server import HTTPServer, SimpleHTTPRequestHandler
from socketserver import ThreadingMixIn
from typing import Any, Dict, List, Optional

from database import (
    init_db, save_assessment, get_assessments,
    get_assessment_by_id, delete_assessment, get_dashboard_stats
)
try:
    from scanner.threat_engine import execute_threat_assessment
    from scanner.password_analyzer import analyze_password
except (ImportError, ModuleNotFoundError):
    from threat_engine import execute_threat_assessment
    from password_analyzer import analyze_password
from advisory_db import list_all_advisories, get_advisory

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    """Multi-threaded HTTP Server for responsive concurrent handling."""
    daemon_threads = True

class ThreatAssessmentHandler(SimpleHTTPRequestHandler):
    """Custom HTTP Request Handler serving static frontend & REST API."""

    def end_headers(self):
        # Add CORS and standard security headers for the app itself
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        parsed_url = urlparse(self.path)
        path = parsed_url.path
        query = parse_qs(parsed_url.query)

        # API: Network Info for LAN & Mobile access
        if path == "/api/network-info":
            import socket
            ips = []
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                detected_ip = s.getsockname()[0]
                s.close()
                if detected_ip and detected_ip != "127.0.0.1":
                    ips.append(detected_ip)
            except Exception:
                pass
            try:
                for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
                    if not ip.startswith("127.") and ip not in ips:
                        ips.append(ip)
            except Exception:
                pass
            if "172.20.10.3" not in ips:
                ips.insert(0, "172.20.10.3")
            public_url = None
            pub_file = os.path.join(BASE_DIR, "public_url.txt")
            if os.path.exists(pub_file):
                try:
                    with open(pub_file, "r") as pf:
                        public_url = pf.read().strip()
                except Exception:
                    pass

            port = getattr(self.server, "server_port", 8080)
            self._send_json(200, {
                "success": True,
                "public_url": public_url,
                "primary_ip": ips[0] if ips else "172.20.10.3",
                "lan_urls": [f"http://{ip}:{port}" for ip in ips],
                "port": port
            })
            return

        # 1. API: List Assessments
        if path == "/api/assessments":
            limit = int(query.get("limit", [50])[0])
            offset = int(query.get("offset", [0])[0])
            items = get_assessments(limit, offset)
            self._send_json(200, {"success": True, "data": items})
            return

        # 2. API: Single Assessment
        elif path.startswith("/api/assessments/"):
            try:
                assessment_id = int(path.split("/")[-1])
                data = get_assessment_by_id(assessment_id)
                if data:
                    self._send_json(200, {"success": True, "data": data})
                else:
                    self._send_json(404, {"error": "Assessment not found"})
            except ValueError:
                self._send_json(400, {"error": "Invalid assessment ID"})
            return

        # 3. API: Dashboard Stats
        elif path == "/api/stats":
            stats = get_dashboard_stats()
            self._send_json(200, {"success": True, "data": stats})
            return

        # 4. API: Advisories Catalog
        elif path == "/api/advisories":
            advisories = list_all_advisories()
            search = query.get("search", [""])[0].lower()
            category = query.get("category", [""])[0]

            filtered = advisories
            if search:
                filtered = [
                    a for a in filtered
                    if search in a["title"].lower() or search in a["description"].lower() or search in a["id"].lower()
                ]
            if category:
                filtered = [a for a in filtered if a.get("category") == category]

            self._send_json(200, {"success": True, "data": filtered})
            return

        # 5. API: Single Advisory
        elif path.startswith("/api/advisories/"):
            adv_id = path.split("/")[-1]
            adv = get_advisory(adv_id)
            self._send_json(200, {"success": True, "data": adv})
            return

        # 6. API: Printable Executive HTML Report
        elif path.startswith("/api/report/"):
            parts = path.strip("/").split("/")
            if len(parts) >= 3 and parts[2].isdigit():
                aid = int(parts[2])
                report_data = get_assessment_by_id(aid)
                if report_data:
                    # Check if JSON export requested
                    if len(parts) == 4 and parts[3] == "json":
                        self._send_json(200, report_data)
                        return
                    # Otherwise serve self-contained HTML report
                    html_content = self._render_executive_report(report_data)
                    self._send_html(200, html_content)
                    return
                else:
                    self._send_json(404, {"error": "Report not found"})
                    return

        # 7. Frontend Static Files Serving
        if path == "/" or path == "/index.html":
            idx_file = os.path.join(STATIC_DIR, "index.html")
            if not os.path.exists(idx_file):
                idx_file = os.path.join(BASE_DIR, "index.html")
            self._serve_file(idx_file, "text/html")
            return
        elif path.startswith("/static/"):
            relative_path = path[len("/static/"):].replace("/", os.sep)
            file_path = os.path.join(STATIC_DIR, relative_path)
            if not os.path.exists(file_path):
                base_name = os.path.basename(file_path)
                root_file = os.path.join(BASE_DIR, base_name)
                if os.path.exists(root_file):
                    file_path = root_file
            if os.path.exists(file_path) and not os.path.isdir(file_path):
                mime, _ = mimetypes.guess_type(file_path)
                self._serve_file(file_path, mime or "application/octet-stream")
                return

        # Fallback 404
        self._send_json(404, {"error": "Resource not found"})

    def do_POST(self):
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        if path == "/api/check-password":
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length == 0:
                self._send_json(400, {"error": "Missing password payload"})
                return

            try:
                post_data = self.rfile.read(content_length).decode("utf-8")
                body = json.loads(post_data)
                password = body.get("password", "")
                result = analyze_password(password)
                self._send_json(200, {"success": True, "data": result})
            except Exception as e:
                self._send_json(500, {"error": f"Password analysis failed: {str(e)}"})
            return

        if path == "/api/assess":
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length == 0:
                self._send_json(400, {"error": "Missing request payload"})
                return

            try:
                post_data = self.rfile.read(content_length).decode("utf-8")
                body = json.loads(post_data)
                target = body.get("target", "").strip()
                scan_mode = body.get("mode", "auto")

                if not target:
                    self._send_json(400, {"error": "Target URL or Domain is required"})
                    return

                # Execute threat assessment
                report = execute_threat_assessment(target, scan_mode=scan_mode)
                
                # Persist in SQLite
                assessment_id = save_assessment(report)
                report["id"] = assessment_id

                self._send_json(200, {
                    "success": True,
                    "assessment_id": assessment_id,
                    "report": report
                })
            except Exception as e:
                self._send_json(500, {"error": f"Assessment execution failed: {str(e)}"})
            return

        self._send_json(404, {"error": "Endpoint not found"})

    def do_DELETE(self):
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        if path.startswith("/api/assessments/"):
            try:
                assessment_id = int(path.split("/")[-1])
                success = delete_assessment(assessment_id)
                if success:
                    self._send_json(200, {"success": True, "message": "Assessment deleted successfully"})
                else:
                    self._send_json(404, {"error": "Assessment not found"})
            except ValueError:
                self._send_json(400, {"error": "Invalid assessment ID"})
            return

        self._send_json(404, {"error": "Endpoint not found"})

    # --- Helper methods ---
    def _send_json(self, status_code: int, data: Any):
        payload = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _send_html(self, status_code: int, html_str: str):
        payload = html_str.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _serve_file(self, file_path: str, mime_type: str):
        try:
            with open(file_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", mime_type)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            self._send_json(500, {"error": f"Failed reading file: {str(e)}"})

    def _render_executive_report(self, report: Dict[str, Any]) -> str:
        """Render a clean, printable HTML executive security advisory report."""
        target = report.get("hostname", "Target")
        score = report.get("overall_score", 0)
        grade = report.get("grade", "F")
        level = report.get("threat_level", "HIGH")
        timestamp = report.get("timestamp", "")
        summary = report.get("executive_summary", "")
        findings = report.get("findings", [])
        counts = report.get("severity_counts", {})

        color_map = {
            "CRITICAL": "#ef4444",
            "HIGH": "#f97316",
            "ELEVATED": "#eab308",
            "MODERATE": "#3b82f6",
            "LOW": "#10b981"
        }
        theme_color = color_map.get(level, "#3b82f6")

        findings_html = ""
        for idx, f in enumerate(findings, 1):
            sev = f.get("severity", "LOW")
            sev_color = color_map.get(sev, "#6b7280")
            remed_code = f.get("remediation_code", {})
            code_blocks = ""
            for platform, code in remed_code.items():
                code_blocks += f"""
                <div style="margin-top: 8px;">
                    <div style="font-size: 11px; font-weight: bold; text-transform: uppercase; color: #94a3b8;">Platform: {platform}</div>
                    <pre style="background: #1e293b; color: #38bdf8; padding: 10px; border-radius: 6px; font-size: 12px; overflow-x: auto;">{code}</pre>
                </div>
                """

            findings_html += f"""
            <div style="border: 1px solid #334155; border-radius: 8px; padding: 16px; margin-bottom: 16px; background: #0f172a;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                    <h3 style="margin: 0; color: #f8fafc; font-size: 16px;">#{idx}. {f.get('title')}</h3>
                    <span style="background: {sev_color}; color: #fff; padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: bold;">{sev} | CVSS {f.get('cvss_score', 'N/A')}</span>
                </div>
                <div style="font-size: 12px; color: #94a3b8; margin-bottom: 8px;">
                    <strong>Category:</strong> {f.get('category')} &bull; 
                    <strong>OWASP:</strong> {f.get('owasp_category', 'N/A')} &bull; 
                    <strong>NIST:</strong> {f.get('nist_framework', 'N/A')}
                </div>
                <p style="color: #cbd5e1; font-size: 13px; line-height: 1.5; margin: 4px 0 10px 0;">{f.get('description')}</p>
                <div style="background: #1e293b; border-left: 3px solid #38bdf8; padding: 8px 12px; border-radius: 4px; font-size: 13px; color: #e2e8f0; margin-bottom: 10px;">
                    <strong>Action Required:</strong> {f.get('remediation_summary', 'Implement standard security controls.')}
                </div>
                {code_blocks}
            </div>
            """

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Security Assessment Report - {target}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background: #0b0f19; color: #f1f5f9; padding: 30px; margin: 0; }}
        .container {{ max-width: 900px; margin: 0 auto; background: #0f172a; padding: 36px; border-radius: 12px; border: 1px solid #1e293b; box-shadow: 0 10px 30px rgba(0,0,0,0.5); }}
        .header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #334155; padding-bottom: 20px; margin-bottom: 24px; }}
        .badge {{ display: inline-block; padding: 6px 14px; border-radius: 9999px; font-weight: bold; font-size: 14px; background: {theme_color}; color: white; }}
        .score-box {{ text-align: center; background: #1e293b; padding: 16px 24px; border-radius: 8px; border: 1px solid #334155; }}
        .stat-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0; }}
        .stat-card {{ background: #1e293b; padding: 12px; border-radius: 6px; text-align: center; border: 1px solid #334155; }}
        .print-btn {{ background: #38bdf8; color: #0f172a; border: none; padding: 10px 20px; border-radius: 6px; font-weight: bold; cursor: pointer; float: right; margin-bottom: 16px; }}
        @media print {{
            .print-btn {{ display: none; }}
            body {{ background: #ffffff; color: #000000; padding: 0; }}
            .container {{ border: none; box-shadow: none; padding: 0; background: #ffffff; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <button class="print-btn" onclick="window.print()">Print / Export PDF</button>
        <div style="clear: both;"></div>
        <div class="header">
            <div>
                <h1 style="margin: 0; font-size: 24px; color: #38bdf8;">Digital Threat Assessment & Advisory Report</h1>
                <div style="font-size: 14px; color: #94a3b8; margin-top: 6px;">Target Infrastructure: <strong>{target}</strong></div>
                <div style="font-size: 12px; color: #64748b; margin-top: 4px;">Assessed: {timestamp}</div>
            </div>
            <div class="score-box">
                <div style="font-size: 12px; color: #94a3b8; text-transform: uppercase;">Posture Score</div>
                <div style="font-size: 38px; font-weight: 800; color: #f8fafc;">{score}<span style="font-size: 18px; color: #94a3b8;">/100</span></div>
                <span class="badge">Grade {grade} &bull; {level} RISK</span>
            </div>
        </div>

        <div style="background: #1e293b; padding: 16px; border-radius: 8px; border-left: 4px solid {theme_color}; margin-bottom: 24px;">
            <h4 style="margin: 0 0 6px 0; text-transform: uppercase; font-size: 12px; color: #94a3b8;">Executive Summary</h4>
            <p style="margin: 0; font-size: 14px; line-height: 1.6; color: #e2e8f0;">{summary}</p>
        </div>

        <div class="stat-grid">
            <div class="stat-card">
                <div style="font-size: 24px; font-weight: bold; color: #ef4444;">{counts.get('CRITICAL', 0)}</div>
                <div style="font-size: 11px; color: #94a3b8;">CRITICAL FINDINGS</div>
            </div>
            <div class="stat-card">
                <div style="font-size: 24px; font-weight: bold; color: #f97316;">{counts.get('HIGH', 0)}</div>
                <div style="font-size: 11px; color: #94a3b8;">HIGH SEVERITY</div>
            </div>
            <div class="stat-card">
                <div style="font-size: 24px; font-weight: bold; color: #eab308;">{counts.get('MEDIUM', 0)}</div>
                <div style="font-size: 11px; color: #94a3b8;">MEDIUM SEVERITY</div>
            </div>
            <div class="stat-card">
                <div style="font-size: 24px; font-weight: bold; color: #3b82f6;">{counts.get('LOW', 0)}</div>
                <div style="font-size: 11px; color: #94a3b8;">LOW / INFO</div>
            </div>
        </div>

        <h2 style="font-size: 18px; color: #38bdf8; margin: 30px 0 16px 0; border-bottom: 1px solid #334155; padding-bottom: 8px;">
            Detailed Security Advisories & Remediation Directives ({len(findings)} Total)
        </h2>
        {findings_html}

        <div style="margin-top: 40px; text-align: center; font-size: 12px; color: #64748b; border-top: 1px solid #1e293b; padding-top: 16px;">
            Generated by Web-Based Digital Threat Assessment & Security Advisory System &bull; Aligned with NIST CSF & OWASP Top 10
        </div>
    </div>
</body>
</html>"""

def run_server(port: int = 8080, auto_open: bool = True):
    """Initialize DB and boot up threaded server with resilient port binding and browser launch."""
    import time
    import webbrowser
    import threading

    init_db()
    
    if "PORT" in os.environ:
        ports_to_try = [port]
    else:
        ports_to_try = [port, 8081, 8082, 8000, 5000, 8888]
    httpd = None
    active_port = port

    for p in ports_to_try:
        try:
            # Bind to 0.0.0.0 to accept both localhost and 127.0.0.1 connections
            server_address = ("0.0.0.0", p)
            httpd = ThreadedHTTPServer(server_address, ThreatAssessmentHandler)
            active_port = p
            break
        except OSError:
            continue

    if not httpd:
        server_address = ("0.0.0.0", 0)
        httpd = ThreadedHTTPServer(server_address, ThreatAssessmentHandler)
        active_port = httpd.server_port

    url_local = f"http://127.0.0.1:{active_port}"
    url_host = f"http://localhost:{active_port}"
    print(f"\n=========================================================================")
    print(f"  Web-Based Digital Threat Assessment & Security Advisory System")
    print(f"=========================================================================")
    print(f"[*] Server listening on all interfaces at port {active_port}")
    print(f"[*] Primary Web URL: {url_local}")
    print(f"[*] Alternative URL: {url_host}")
    print(f"[*] Press Ctrl+C in this terminal to stop.")
    print(f"=========================================================================\n")

    if auto_open:
        def _launch():
            time.sleep(0.5)
            try:
                webbrowser.open(url_local)
            except Exception:
                pass
        t = threading.Thread(target=_launch, daemon=True)
        t.start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Server shutdown.")

if __name__ == "__main__":
    env_port = os.environ.get("PORT")
    if env_port:
        port = int(env_port)
        auto_open = False
    elif len(sys.argv) > 1:
        port = int(sys.argv[1])
        auto_open = True
    else:
        port = 8080
        auto_open = True
    run_server(port, auto_open=auto_open)
