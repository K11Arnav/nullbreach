import asyncio
from typing import Any, Dict, List, Optional
import logging

logger = logging.getLogger(__name__)

class TriageStore:
    """
    Holds per-scan triage and patch state.
    Pipeline blocks on events. API routes set decisions and signal events.
    """
    def __init__(self):
        self._scans: Dict[str, Dict[str, Any]] = {}
        self._patches: Dict[str, Dict[str, Any]] = {}  # scan_id -> patch state

    def init_scan(self, scan_id: str, findings: List[Dict[str, Any]]):
        """Called by pipeline when triage gate is reached."""
        if scan_id in self._scans:
            logger.info(f"Scan {scan_id} already in triage store. Preserving existing decisions.")
            return

        logger.info(f"Initializing triage store for scan {scan_id} with {len(findings)} findings")
        self._scans[scan_id] = {
            "findings": {f["hypothesis_id"]: {**f, "decision": None, "context": None, "reeval": None} for f in findings},
            "event": asyncio.Event(),
            "status": "awaiting",   # "awaiting" | "complete"
        }

    def set_decision(self, scan_id: str, finding_id: str, decision: str, context: Optional[str] = None):
        """Called by API route when user submits a decision."""
        scan = self._scans.get(scan_id)
        if not scan:
            raise KeyError(f"scan {scan_id} not in triage store")
        
        target_fid = None
        if finding_id in scan["findings"]:
            target_fid = finding_id
        else:
            for fid, f in scan["findings"].items():
                if fid == finding_id or f.get("id") == finding_id:
                    target_fid = fid
                    break
        
        if not target_fid:
            raise KeyError(f"finding {finding_id} not in scan {scan_id}")

        scan["findings"][target_fid]["decision"] = decision
        scan["findings"][target_fid]["context"] = context

        # Log progress but do NOT auto-unblock — the user must click
        # "Begin Exploit Phase" to explicitly start the remediation pipeline.
        all_decided = all(
            f["decision"] is not None and f["decision"] != "context"
            for f in scan["findings"].values()
        )
        if all_decided:
            logger.info(f"All triage decisions received for scan {scan_id}. Waiting for explicit 'Begin Exploit Phase'.")

    def mark_completed(self, scan_id: str):
        """Force unblock scan triage."""
        scan = self._scans.get(scan_id)
        if scan:
            logger.info(f"Manually marking triage as complete for scan {scan_id}")
            scan["status"] = "complete"
            scan["event"].set()
        else:
            logger.warning(f"Attempted to mark non-existent scan {scan_id} as complete")

    def set_reevaluation(self, scan_id: str, finding_id: str, result: Dict[str, Any]):
        """Called after Agent 2 re-evaluates a context submission."""
        scan = self._scans.get(scan_id)
        if scan and finding_id in scan["findings"]:
            scan["findings"][finding_id]["reeval"] = result
            # Reset decision to None so user has to make a final choice
            scan["findings"][finding_id]["decision"] = None

    async def wait_for_completion(self, scan_id: str, timeout: float = 3600.0):
        """Pipeline blocks here for triage."""
        scan = self._scans.get(scan_id)
        if not scan:
            raise KeyError(f"scan {scan_id} not found")
        try:
            await asyncio.wait_for(scan["event"].wait(), timeout=timeout)
        except asyncio.TimeoutError:
            raise TimeoutError(f"Triage timed out after {timeout}s for scan {scan_id}")

    # ─── Patch Approvals ───

    def init_patch(self, scan_id: str, patch_data: Dict[str, Any]):
        """Called by pipeline when Agent 5 generates a patch."""
        logger.info(f"Initializing patch store for scan {scan_id}")
        self._patches[scan_id] = {
            "patch": patch_data,
            "event": asyncio.Event(),
            "decision": None, # "approve" | "reject"
            "note": None
        }

    def set_patch_decision(self, scan_id: str, approved: bool, note: Optional[str] = None):
        """Called by API route when user approves/rejects patch."""
        patch = self._patches.get(scan_id)
        if not patch:
            raise KeyError(f"No patch pending for scan {scan_id}")
        
        patch["decision"] = "approve" if approved else "reject"
        patch["note"] = note
        patch["event"].set()
        logger.info(f"Patch decision for scan {scan_id}: {patch['decision']}. Unblocking pipeline.")

    async def wait_for_patch_approval(self, scan_id: str, timeout: float = 3600.0) -> Dict[str, Any]:
        """Pipeline blocks here for patch approval."""
        patch = self._patches.get(scan_id)
        if not patch:
            raise KeyError(f"No patch pending for scan {scan_id}")
        try:
            await asyncio.wait_for(patch["event"].wait(), timeout=timeout)
            return {"approved": patch["decision"] == "approve", "note": patch["note"]}
        except asyncio.TimeoutError:
            raise TimeoutError(f"Patch approval timed out after {timeout}s for scan {scan_id}")

    # ─── Cleanup & Retrieval ───

    def get_decisions(self, scan_id: str) -> List[Dict[str, Any]]:
        scan = self._scans.get(scan_id)
        return list(scan["findings"].values()) if scan else []

    def get_all(self, scan_id: str) -> List[Dict[str, Any]]:
        scan = self._scans.get(scan_id)
        return list(scan["findings"].values()) if scan else []

    def get_patch(self, scan_id: str) -> Optional[Dict[str, Any]]:
        return self._patches.get(scan_id)

    def cleanup(self, scan_id: str):
        self._scans.pop(scan_id, None)
        self._patches.pop(scan_id, None)


# Singleton
triage_store = TriageStore()

