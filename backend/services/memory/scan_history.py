import json, hashlib, os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, List
from dataclasses import dataclass, asdict

HISTORY_DIR = Path(os.environ.get("NULLBREACH_CACHE_DIR", "/tmp/nullbreach_cache")) / "history"

@dataclass
class ScanRecord:
    scan_id: str
    repo_path: str
    status: str
    vulns_found: int = 0
    vulns_fixed: int = 0
    exploits_successful: int = 0
    report_path: Optional[str] = None

class ScanHistory:
    def __init__(self):
        HISTORY_DIR.mkdir(parents=True, exist_ok=True)

    def _path(self, repo_fingerprint: str) -> Path:
        h = hashlib.sha256(repo_fingerprint.encode()).hexdigest()[:16]
        return HISTORY_DIR / f"scan_{h}.json"

    def get_last_scan(self, repo_fingerprint: str) -> dict | None:
        path = self._path(repo_fingerprint)
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text())
        except Exception:
            return None

    def save_scan(self, repo_fingerprint: str, report: dict):
        try:
            path = self._path(repo_fingerprint)
            path.write_text(json.dumps(report, indent=2, default=str))
        except Exception:
            pass   # never let save failure affect the pipeline

    def compute_delta(self, previous: dict, current: dict) -> dict:
        try:
            # Use hypothesis_id instead of id
            prev_ids = {f.get("hypothesis_id") for f in previous.get("all_hypotheses", [])}
            curr_ids = {f.get("hypothesis_id") for f in current.get("all_hypotheses", [])}
            prev_approved = {f.get("hypothesis_id") for f in previous.get("approved_findings", [])}
            curr_approved = {f.get("hypothesis_id") for f in current.get("approved_findings", [])}
            
            # Filter out None
            prev_ids = {i for i in prev_ids if i}
            curr_ids = {i for i in curr_ids if i}
            prev_approved = {i for i in prev_approved if i}
            curr_approved = {i for i in curr_approved if i}

            return {
                "fixed":       len(prev_approved - curr_approved),
                "new_findings": len(curr_ids - prev_ids),
                "persistent":  len(prev_approved & curr_approved),
            }
        except Exception:
            return {"fixed": 0, "new_findings": 0, "persistent": 0}

    # Compatibility methods for API
    def start_scan(self, repo_path: str, scan_id: str):
        """Register the start of a scan."""
        # For now, we use the fingerprint-based storage.
        # We'll create a minimal record.
        repo_fingerprint = repo_path # Simplification
        path = self._path(repo_fingerprint)
        initial_data = {
            "scan_id": scan_id,
            "repo": repo_path,
            "status": "running",
            "started_at": datetime.now(timezone.utc).isoformat(),
        }
        self.save_scan(repo_fingerprint, initial_data)

    def complete_scan(self, scan_id: str, **kwargs):
        """Finalize a scan record with results."""
        record = self.get_scan(scan_id)
        if record:
            repo_fingerprint = record.repo_path
            path = self._path(repo_fingerprint)
            if path.exists():
                data = json.loads(path.read_text())
                data.update(kwargs)
                data["status"] = "completed"
                data["completed_at"] = datetime.now(timezone.utc).isoformat()
                self.save_scan(repo_fingerprint, data)

    def record_finding(self, scan_id: str, **finding_data):
        """Record an individual finding for a scan."""
        record = self.get_scan(scan_id)
        if record:
            repo_fingerprint = record.repo_path
            path = self._path(repo_fingerprint)
            if path.exists():
                data = json.loads(path.read_text())
                if "all_hypotheses" not in data:
                    data["all_hypotheses"] = []
                data["all_hypotheses"].append(finding_data)
                self.save_scan(repo_fingerprint, data)

    def fail_scan(self, scan_id: str, error: str = ""):
        """Mark a scan as failed."""
        record = self.get_scan(scan_id)
        if record:
            repo_fingerprint = record.repo_path
            path = self._path(repo_fingerprint)
            if path.exists():
                data = json.loads(path.read_text())
                data["status"] = "failed"
                data["error"] = error
                data["failed_at"] = datetime.now(timezone.utc).isoformat()
                self.save_scan(repo_fingerprint, data)

    def get_scan(self, scan_id: str) -> Optional[ScanRecord]:
        # Since we use fingerprint-based storage, we can't easily look up by scan_id 
        # unless we scan all files.
        for f in HISTORY_DIR.glob("scan_*.json"):
            try:
                data = json.loads(f.read_text())
                if data.get("scan_id") == scan_id:
                    return ScanRecord(
                        scan_id=data["scan_id"],
                        repo_path=data.get("repo", ""),
                        status=data.get("status", "unknown"),
                        vulns_found=len(data.get("all_hypotheses", [])),
                        vulns_fixed=data.get("delta", {}).get("fixed", 0) if data.get("delta") else 0,
                        exploits_successful=len(data.get("exploit_attempts", [])),
                        report_path=data.get("report_path")
                    )
            except Exception:
                continue
        return None

    def list_scans(self, repo_path: Optional[str] = None, limit: int = 20) -> List[ScanRecord]:
        results = []
        for f in HISTORY_DIR.glob("scan_*.json"):
            try:
                data = json.loads(f.read_text())
                if repo_path and data.get("repo") != repo_path:
                    continue
                results.append(ScanRecord(
                    scan_id=data["scan_id"],
                    repo_path=data.get("repo", ""),
                    status=data.get("status", "unknown"),
                    vulns_found=len(data.get("all_hypotheses", [])),
                    vulns_fixed=data.get("delta", {}).get("fixed", 0) if data.get("delta") else 0,
                    exploits_successful=len(data.get("exploit_attempts", [])),
                    report_path=data.get("report_path")
                ))
            except Exception:
                continue
            if len(results) >= limit:
                break
        return results

scan_history = ScanHistory()
