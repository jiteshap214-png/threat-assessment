"""
SQLite Database Storage Layer for Digital Threat Assessments & Audit Logs
"""

import sqlite3
import json
import os
from typing import Dict, Any, List, Optional

DB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "threat_assessment.db")

def get_connection() -> sqlite3.Connection:
    """Return a configured sqlite connection."""
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initialize database tables and initial sample data if empty."""
    with get_connection() as conn:
        cursor = conn.cursor()
        
        # Assessments Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                hostname TEXT NOT NULL,
                overall_score INTEGER NOT NULL,
                grade TEXT NOT NULL,
                threat_level TEXT NOT NULL,
                critical_count INTEGER DEFAULT 0,
                high_count INTEGER DEFAULT 0,
                timestamp TEXT NOT NULL,
                report_json TEXT NOT NULL
            )
        """)

        # Audit Logs Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT
            )
        """)
        conn.commit()

        # Seed sample baseline assessments if table is fresh
        cursor.execute("SELECT COUNT(*) as count FROM assessments")
        if cursor.fetchone()["count"] == 0:
            from scanner.threat_engine import execute_threat_assessment
            demo_targets = [
                "https://secure-bank.example",
                "http://unhardened-app.demo",
                "https://paypal-verify-billing.xyz"
            ]
            for target in demo_targets:
                report = execute_threat_assessment(target, scan_mode="simulate")
                sev = report.get("severity_counts", {})
                cursor.execute("""
                    INSERT INTO assessments (
                        target, hostname, overall_score, grade, threat_level,
                        critical_count, high_count, timestamp, report_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    report.get("target"),
                    report.get("hostname"),
                    report.get("overall_score", 0),
                    report.get("grade", "F"),
                    report.get("threat_level", "HIGH"),
                    sev.get("CRITICAL", 0),
                    sev.get("HIGH", 0),
                    report.get("timestamp"),
                    json.dumps(report)
                ))
            conn.commit()

def save_assessment(report: Dict[str, Any]) -> int:
    """Save an assessment report into SQLite."""
    with get_connection() as conn:
        cursor = conn.cursor()
        sev = report.get("severity_counts", {})
        cursor.execute("""
            INSERT INTO assessments (
                target, hostname, overall_score, grade, threat_level,
                critical_count, high_count, timestamp, report_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            report.get("target"),
            report.get("hostname"),
            report.get("overall_score", 0),
            report.get("grade", "F"),
            report.get("threat_level", "HIGH"),
            sev.get("CRITICAL", 0),
            sev.get("HIGH", 0),
            report.get("timestamp"),
            json.dumps(report)
        ))
        assessment_id = cursor.lastrowid

        # Insert audit log
        cursor.execute("""
            INSERT INTO audit_logs (timestamp, action, details)
            VALUES (?, ?, ?)
        """, (
            report.get("timestamp"),
            "ASSESSMENT_EXECUTED",
            f"Assessed {report.get('hostname')} - Score: {report.get('overall_score')}, Grade: {report.get('grade')}"
        ))
        conn.commit()
        return assessment_id

def get_assessments(limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
    """Retrieve list of historical assessments."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, target, hostname, overall_score, grade, threat_level,
                   critical_count, high_count, timestamp
            FROM assessments
            ORDER BY id DESC
            LIMIT ? OFFSET ?
        """, (limit, offset))
        rows = cursor.fetchall()
        return [dict(row) for row in rows]

def get_assessment_by_id(assessment_id: int) -> Optional[Dict[str, Any]]:
    """Retrieve full assessment details by ID."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT report_json FROM assessments WHERE id = ?", (assessment_id,))
        row = cursor.fetchone()
        if row:
            data = json.loads(row["report_json"])
            data["id"] = assessment_id
            return data
    return None

def delete_assessment(assessment_id: int) -> bool:
    """Delete an assessment by ID."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM assessments WHERE id = ?", (assessment_id,))
        conn.commit()
        return cursor.rowcount > 0

def get_dashboard_stats() -> Dict[str, Any]:
    """Calculate executive dashboard metrics."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) as total_scans, AVG(overall_score) as avg_score FROM assessments")
        summary = cursor.fetchone()

        total_scans = summary["total_scans"] if summary and summary["total_scans"] else 0
        avg_score = round(summary["avg_score"], 1) if summary and summary["avg_score"] is not None else 0.0

        cursor.execute("""
            SELECT threat_level, COUNT(*) as count
            FROM assessments
            GROUP BY threat_level
        """)
        threat_dist = {row["threat_level"]: row["count"] for row in cursor.fetchall()}

        # Recent 5 scans
        cursor.execute("""
            SELECT id, hostname, overall_score, grade, threat_level, timestamp
            FROM assessments
            ORDER BY id DESC LIMIT 5
        """)
        recent_scans = [dict(r) for r in cursor.fetchall()]

        return {
            "total_scans": total_scans,
            "avg_score": avg_score,
            "threat_distribution": threat_dist,
            "recent_scans": recent_scans
        }
