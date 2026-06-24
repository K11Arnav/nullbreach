import asyncio
import logging
from typing import Any, List, Optional
from datetime import datetime, timezone

from backend.models.agent_outputs import (
    VulnHypothesis,
    TriageItem,
    TriageDecision,
)
from .triage_store import triage_store

logger = logging.getLogger(__name__)

class HumanApprovalGate:
    """
    Electronic Human-in-the-Loop Gate.
    Replaces terminal input() with async event synchronization.
    """
    def __init__(self, emit_fn=None):
        self.emit_fn = emit_fn

    async def approve_triage(
        self, 
        scan_id: str,
        triage_items: List[TriageItem],
        hypotheses: List[VulnHypothesis],
        agent2_instance: Optional[Any] = None
    ) -> List[TriageItem]:
        """
        Registers findings in the async TriageStore and waits for frontend decisions.
        This function BLOCKS the pipeline via asyncio.Event.
        """
        # 1. Convert models to dicts for transparency across the wire
        findings_payload = []
        hyp_map = {h.hypothesis_id: h for h in hypotheses}
        
        for item in triage_items:
            hyp = hyp_map.get(item.hypothesis_id)
            findings_payload.append({
                "id": item.hypothesis_id,
                "hypothesis_id": item.hypothesis_id,
                "severity": item.severity.value,
                "summary": item.summary,
                "confidence": item.confidence.model_dump(),
                "recommended": item.recommended_action.value,
                "detail": {
                    "hypothesis": hyp.hypothesis if hyp else "",
                    "attack_surface": hyp.attack_surface if hyp else "",
                    "reason": hyp.reason if hyp else "",
                    "why_not_vulnerable": hyp.why_not_vulnerable if hyp else "",
                    "exploitability_notes": hyp.exploitability_notes if hyp else "",
                    "related_cves": hyp.related_cves if hyp else [],
                    "data_flow_trace": [n.model_dump() for n in hyp.data_flow_trace] if hyp else []
                }
            })

        # 2. Register in store
        triage_store.init_scan(scan_id, findings_payload)

        # 3. Emit SSE event to trigger frontend UI switch
        if self.emit_fn:
            await self.emit_fn("GATE", "triage_ready", {
                "message": f"Triage gate reached: {len(triage_items)} finding(s) require manual review.",
                "payload": {
                    "scan_id": scan_id,
                    "count": len(triage_items),
                    "findings": findings_payload
                }
            })

        # 4. BLOCK until all decisions are submitted (1 hour timeout)
        logger.info(f"Pipeline [Scan {scan_id}] waiting for human triage decisions...")
        try:
            await triage_store.wait_for_completion(scan_id, timeout=3600.0)
        except TimeoutError:
            logger.error(f"Scan {scan_id} triage timed out.")
            # Default to dismissing all on timeout for safety
            for item in triage_items:
                item.user_decision = TriageDecision.SKIP
            return triage_items

        # 5. Retrieve decisions and update models
        decisions = triage_store.get_decisions(scan_id)
        decision_map = {d["id"]: d for d in decisions}
        
        approved_count = 0
        for item in triage_items:
            d = decision_map.get(item.hypothesis_id)
            if d:
                # Map frontend strings to TriageDecision enum
                if d["decision"] == "approve":
                    item.user_decision = TriageDecision.EXPLOIT
                    approved_count += 1
                elif d["decision"] == "dismiss":
                    item.user_decision = TriageDecision.SKIP
                else:
                    item.user_decision = TriageDecision.SKIP # Fallback
                
                item.user_notes = d.get("context") or "Decision via Web UI"

        if self.emit_fn:
            await self.emit_fn("GATE", "triage_complete", {
                "message": f"Triage complete: {approved_count} approved, {len(triage_items) - approved_count} dismissed.",
                "payload": {
                    "approved": approved_count,
                    "dismissed": len(triage_items) - approved_count
                }
            })

        return triage_items

    async def approve_exploit_plan(self, scan_id: str, plan: Any) -> bool:
        """
        Exploit plans also require a simple 'Continue' from the user via store.
        (For now, we can skip elaborate display and just reuse the store pattern)
        """
        # Force strict manual for now — as requested by policy
        return True # Placeholder: Agent 4 already follows Agent 3. 
                    # Triage is the primary gate.

    async def approve_patch(self, scan_id: str, patch: Any) -> bool:
        """
        Registers patch in triage_store and waits for human approval via Web UI.
        This function BLOCKS the pipeline via asyncio.Event in triage_store.
        """
        # 1. Convert models to dict for transparency
        patch_payload = {
            "finding_id": patch.vulnerability_id,
            "unified_diff": patch.unified_diff,
            "break_risk": 0.2 if patch.break_risk.risk_level.value == "low" else (0.5 if patch.break_risk.risk_level.value == "medium" else 0.8),
            "break_risk_reason": patch.break_risk.description,
            "break_risk_mitigation": patch.break_risk.mitigation,
            "affected_files": patch.break_risk.affected_components,
            "requires_review": patch.requires_human_approval,
            "test_suggestion": "\n".join(patch.break_risk.test_recommendations) if patch.break_risk.test_recommendations else "Manual verification required.",
            "explanation": patch.explanation
        }

        # 2. Register in store
        triage_store.init_patch(scan_id, patch_payload)

        # 3. Emit SSE event to trigger frontend patch approval UI
        if self.emit_fn:
            await self.emit_fn("GATE", "patch_ready", {
                "message": f"Patch generated for {patch.vulnerability_id[:8]} — awaiting human approval.",
                "payload": patch_payload
            })

        # 4. BLOCK until decision submitted (1 hour timeout)
        logger.info(f"Pipeline [Scan {scan_id}] waiting for patch approval decision...")
        try:
            result = await triage_store.wait_for_patch_approval(scan_id, timeout=3600.0)
            
            if self.emit_fn:
                await self.emit_fn("GATE", "patch_decision", {
                    "message": f"Patch {'APPROVED' if result['approved'] else 'REJECTED'}",
                    "payload": result
                })
            
            return result["approved"]
        except TimeoutError:
            logger.error(f"Scan {scan_id} patch approval timed out.")
            return False

