"""
memory/scan_history.py — Cross-run Delta Tracking

Persists scan metadata across runs so Agent 6 can produce
delta-aware audit reports (what changed since the last scan).
"""

from __future__ import annotations

import json
import logging
import sqlite3
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)


@dataclass
class ScanRecord:
    """A historical scan record."""
    scan_id: str
    repo_path: str
    started_at: float
    completed_at: Optional[float] = None
    status: str = "running"  # running | completed | failed
    vulns_found: int = 0
    vulns_fixed: int = 0
    exploits_successful: int = 0
    report_path: Optional[str] = None
    metadata: dict[str, Any] = None
    
    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class ScanHistory:
    """SQLite-backed scan history for cross-run delta tracking."""
    
    def __init__(self, db_path: str = "scan_history.db"):
        self.db_path = db_path
        self._init_db()
    
    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    repo_path TEXT NOT NULL,
                    started_at REAL NOT NULL,
                    completed_at REAL,
                    status TEXT DEFAULT 'running',
                    vulns_found INTEGER DEFAULT 0,
                    vulns_fixed INTEGER DEFAULT 0,
                    exploits_successful INTEGER DEFAULT 0,
                    report_path TEXT,
                    metadata TEXT DEFAULT '{}'
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scan_findings (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    file TEXT,
                    line INTEGER,
                    description TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_scan_repo
                ON scans(repo_path, started_at)
            """)
    
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn
    
    def start_scan(self, repo_path: str, scan_id: Optional[str] = None) -> str:
        """Register a new scan. Returns scan_id."""
        if scan_id is None:
            scan_id = str(uuid.uuid4())
        
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (scan_id, repo_path, started_at, status)
                VALUES (?, ?, ?, 'running')
                """,
                (scan_id, repo_path, time.time()),
            )
        
        logger.info("Started scan %s for %s", scan_id, repo_path)
        return scan_id
    
    def complete_scan(
        self,
        scan_id: str,
        vulns_found: int = 0,
        vulns_fixed: int = 0,
        exploits_successful: int = 0,
        report_path: Optional[str] = None,
    ) -> None:
        """Mark a scan as completed."""
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE scans SET
                    completed_at = ?,
                    status = 'completed',
                    vulns_found = ?,
                    vulns_fixed = ?,
                    exploits_successful = ?,
                    report_path = ?
                WHERE scan_id = ?
                """,
                (
                    time.time(), vulns_found, vulns_fixed,
                    exploits_successful, report_path, scan_id,
                ),
            )
    
    def fail_scan(self, scan_id: str, error: str = "") -> None:
        """Mark a scan as failed."""
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE scans SET
                    completed_at = ?,
                    status = 'failed',
                    metadata = ?
                WHERE scan_id = ?
                """,
                (time.time(), json.dumps({"error": error}), scan_id),
            )
    
    def record_finding(
        self,
        scan_id: str,
        finding_id: str,
        severity: str,
        status: str,
        file: Optional[str] = None,
        line: Optional[int] = None,
        description: str = "",
    ) -> None:
        """Record a finding for delta tracking."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scan_findings
                    (id, scan_id, finding_id, severity, status, file, line, description)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()), scan_id, finding_id,
                    severity, status, file, line, description,
                ),
            )
    
    def get_last_scan(self, repo_path: str) -> Optional[ScanRecord]:
        """Get the most recent completed scan for a repo."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM scans
                WHERE repo_path = ? AND status = 'completed'
                ORDER BY started_at DESC LIMIT 1
                """,
                (repo_path,),
            ).fetchone()
        
        if row:
            return self._row_to_record(row)
        return None
    
    def get_scan(self, scan_id: str) -> Optional[ScanRecord]:
        """Get a specific scan by ID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()
        
        if row:
            return self._row_to_record(row)
        return None
    
    def get_last_scan_id(self, repo_path: str) -> Optional[str]:
        """Get the scan_id of the most recent completed scan for a repo."""
        record = self.get_last_scan(repo_path)
        return record.scan_id if record else None
    
    def compute_delta(
        self,
        current_scan_id: str,
        previous_scan_id: str,
    ) -> dict[str, Any]:
        """
        Compute delta between two scans.
        
        Returns:
            {
                "new_findings": [...],
                "resolved_findings": [...],
                "persistent_findings": [...],
                "regression_findings": [...],
            }
        """
        with self._connect() as conn:
            current = conn.execute(
                "SELECT * FROM scan_findings WHERE scan_id = ?",
                (current_scan_id,),
            ).fetchall()
            
            previous = conn.execute(
                "SELECT * FROM scan_findings WHERE scan_id = ?",
                (previous_scan_id,),
            ).fetchall()
        
        current_ids = {r["finding_id"]: dict(r) for r in current}
        previous_ids = {r["finding_id"]: dict(r) for r in previous}
        
        new_ids = set(current_ids.keys()) - set(previous_ids.keys())
        resolved_ids = set(previous_ids.keys()) - set(current_ids.keys())
        persistent_ids = set(current_ids.keys()) & set(previous_ids.keys())
        
        # Regressions: were fixed but came back
        regression_ids = set()
        for fid in persistent_ids:
            if (
                previous_ids[fid]["status"] == "fixed"
                and current_ids[fid]["status"] != "fixed"
            ):
                regression_ids.add(fid)
        
        return {
            "new_findings": [current_ids[fid] for fid in new_ids],
            "resolved_findings": [previous_ids[fid] for fid in resolved_ids],
            "persistent_findings": [current_ids[fid] for fid in persistent_ids - regression_ids],
            "regression_findings": [current_ids[fid] for fid in regression_ids],
        }
    
    def list_scans(
        self,
        repo_path: Optional[str] = None,
        limit: int = 20,
    ) -> list[ScanRecord]:
        """List recent scans."""
        with self._connect() as conn:
            if repo_path:
                rows = conn.execute(
                    """
                    SELECT * FROM scans
                    WHERE repo_path = ?
                    ORDER BY started_at DESC LIMIT ?
                    """,
                    (repo_path, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM scans ORDER BY started_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        
        return [self._row_to_record(row) for row in rows]
    
    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> ScanRecord:
        metadata = {}
        try:
            metadata = json.loads(row["metadata"]) if row["metadata"] else {}
        except (json.JSONDecodeError, TypeError):
            pass
        
        return ScanRecord(
            scan_id=row["scan_id"],
            repo_path=row["repo_path"],
            started_at=row["started_at"],
            completed_at=row["completed_at"],
            status=row["status"],
            vulns_found=row["vulns_found"],
            vulns_fixed=row["vulns_fixed"],
            exploits_successful=row["exploits_successful"],
            report_path=row["report_path"],
            metadata=metadata,
        )
