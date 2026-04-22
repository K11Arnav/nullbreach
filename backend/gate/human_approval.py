"""
gate/human_approval.py — Blocking Synchronous Human Approval Gate

No LLM call — purely a UI gate with audit logging.
Blocks execution until the human approves or rejects.

Audit log is written BEFORE the action it records, not after.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from schemas.agent_outputs import (
    ExploitPlan,
    PatchProposal,
    TriageItem,
    TriageDecision,
)

logger = logging.getLogger(__name__)


@dataclass
class ApprovalRequest:
    """A request for human approval."""
    request_id: str
    request_type: str  # "triage" | "exploit" | "patch"
    summary: str
    details: dict[str, Any]
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    decision: Optional[str] = None
    decision_notes: Optional[str] = None
    decided_at: Optional[str] = None


class HumanApprovalGate:
    """
    Blocking synchronous approval gate.
    
    In CLI mode: prompts in terminal.
    Audit log: every decision is logged to a file.
    """
    
    def __init__(
        self,
        audit_log_path: str = "approval_audit.jsonl",
        auto_approve: bool = False,
    ):
        self.audit_log_path = Path(audit_log_path)
        self.auto_approve = auto_approve
        self._history: list[ApprovalRequest] = []
    
    def approve_triage(
        self, triage_items: list[TriageItem]
    ) -> list[TriageItem]:
        """
        Present vulnerability triage to user for approval.
        Returns triage items with user decisions set.
        """
        print("\n" + "=" * 70)
        print("  🔍 VULNERABILITY TRIAGE — Human Review Required")
        print("=" * 70)
        
        for i, item in enumerate(triage_items, 1):
            print(f"\n{'─' * 60}")
            print(f"  [{i}/{len(triage_items)}] {item.hypothesis_id}")
            print(f"  Severity:    {item.severity.value.upper()}")
            print(
                f"  Confidence:  "
                f"static={item.confidence.static_confidence:.2f}, "
                f"exploitability={item.confidence.exploitability_confidence:.2f}"
            )
            print(f"  Summary:     {item.summary}")
            print(
                f"  Recommended: {item.recommended_action.value}"
            )
            print(f"{'─' * 60}")
            
            if self.auto_approve:
                item.user_decision = item.recommended_action
                item.user_notes = "Auto-approved"
                print(f"  → Auto-approved: {item.recommended_action.value}")
            else:
                decision = self._prompt_decision(
                    f"  Decision [exploit/skip/defer/manual_review] "
                    f"(default: {item.recommended_action.value}): ",
                    valid=["exploit", "skip", "defer", "manual_review"],
                    default=item.recommended_action.value,
                )
                item.user_decision = TriageDecision(decision)
                
                notes = input("  Notes (optional): ").strip()
                item.user_notes = notes or None
            
            # Audit log — written BEFORE any downstream action
            self._log_decision(ApprovalRequest(
                request_id=item.hypothesis_id,
                request_type="triage",
                summary=item.summary,
                details={
                    "severity": item.severity.value,
                    "confidence": item.confidence.model_dump(),
                    "recommended": item.recommended_action.value,
                },
                decision=item.user_decision.value,
                decision_notes=item.user_notes,
                decided_at=datetime.now(timezone.utc).isoformat(),
            ))
        
        approved_count = sum(
            1 for t in triage_items
            if t.user_decision == TriageDecision.EXPLOIT
        )
        print(f"\n  ✅ {approved_count}/{len(triage_items)} approved for exploitation")
        print("=" * 70 + "\n")
        
        return triage_items
    
    def approve_exploit_plan(
        self, plan: ExploitPlan
    ) -> bool:
        """
        Request approval before executing an exploit plan.
        Returns True if approved.
        """
        print(f"\n{'─' * 60}")
        print(f"  ⚡ EXPLOIT PLAN — {plan.plan_id}")
        print(f"  Family:      {plan.attack_family}")
        print(f"  Priority:    {plan.priority_score:.2f}")
        print(f"  Noise Level: {plan.estimated_noise_level}")
        print(f"  Rationale:   {plan.pivot_rationale}")
        print(f"  Steps:       {len(plan.steps)}")
        for step in plan.steps:
            print(
                f"    {step.step_number}. [{step.tool}] {step.action}"
            )
        print(f"{'─' * 60}")
        
        if self.auto_approve:
            print("  → Auto-approved")
            # Audit BEFORE action
            self._log_decision(ApprovalRequest(
                request_id=plan.plan_id,
                request_type="exploit",
                summary=f"{plan.attack_family} exploit plan",
                details=plan.model_dump(),
                decision="approved",
                decided_at=datetime.now(timezone.utc).isoformat(),
            ))
            return True
        
        decision = self._prompt_decision(
            "  Approve? [y/n] (default: y): ",
            valid=["y", "n"],
            default="y",
        )
        
        approved = decision == "y"
        # Audit BEFORE action (exploit execution follows this return)
        self._log_decision(ApprovalRequest(
            request_id=plan.plan_id,
            request_type="exploit",
            summary=f"{plan.attack_family} exploit plan",
            details=plan.model_dump(),
            decision="approved" if approved else "rejected",
            decided_at=datetime.now(timezone.utc).isoformat(),
        ))
        
        return approved
    
    def approve_patch(
        self, patch: PatchProposal
    ) -> bool:
        """
        Request approval before applying a patch.
        Returns True if approved.
        """
        print(f"\n{'─' * 60}")
        print(f"  🩹 PATCH PROPOSAL — {patch.patch_id}")
        print(f"  File:         {patch.file}")
        print(f"  Break Risk:   {patch.break_risk.risk_level.value.upper()}")
        print(f"  Description:  {patch.break_risk.description}")
        print(f"  Explanation:  {patch.explanation}")
        print(f"\n  Diff:")
        for line in patch.unified_diff.splitlines()[:30]:
            if line.startswith("+"):
                print(f"    \033[32m{line}\033[0m")
            elif line.startswith("-"):
                print(f"    \033[31m{line}\033[0m")
            else:
                print(f"    {line}")
        if len(patch.unified_diff.splitlines()) > 30:
            print(f"    ... ({len(patch.unified_diff.splitlines()) - 30} more lines)")
        print(f"{'─' * 60}")
        
        if self.auto_approve:
            print("  → Auto-approved")
            # Audit BEFORE action (patch apply follows this return)
            self._log_decision(ApprovalRequest(
                request_id=patch.patch_id,
                request_type="patch",
                summary=f"Patch for {patch.file}",
                details={"break_risk": patch.break_risk.model_dump()},
                decision="approved",
                decided_at=datetime.now(timezone.utc).isoformat(),
            ))
            patch.human_approved = True
            return True
        
        decision = self._prompt_decision(
            "  Apply patch? [y/n] (default: n): ",
            valid=["y", "n"],
            default="n",
        )
        
        approved = decision == "y"
        patch.human_approved = approved
        
        if approved:
            notes = input("  Approval notes (optional): ").strip()
            patch.approval_notes = notes or None
        
        # Audit BEFORE action (patch apply follows this return)
        self._log_decision(ApprovalRequest(
            request_id=patch.patch_id,
            request_type="patch",
            summary=f"Patch for {patch.file}",
            details={"break_risk": patch.break_risk.model_dump()},
            decision="approved" if approved else "rejected",
            decision_notes=patch.approval_notes,
            decided_at=datetime.now(timezone.utc).isoformat(),
        ))
        
        return approved
    
    def get_audit_log(self) -> list[ApprovalRequest]:
        """Return all approval decisions."""
        return list(self._history)
    
    def _prompt_decision(
        self,
        prompt: str,
        valid: list[str],
        default: str,
    ) -> str:
        """Prompt for a valid decision with retry."""
        while True:
            response = input(prompt).strip().lower()
            if not response:
                return default
            if response in valid:
                return response
            print(f"  Invalid choice. Options: {', '.join(valid)}")
    
    def _log_decision(self, request: ApprovalRequest) -> None:
        """Append decision to audit log file."""
        self._history.append(request)
        
        try:
            with open(self.audit_log_path, "a") as f:
                entry = {
                    "request_id": request.request_id,
                    "type": request.request_type,
                    "summary": request.summary,
                    "decision": request.decision,
                    "notes": request.decision_notes,
                    "timestamp": request.timestamp,
                    "decided_at": request.decided_at,
                }
                f.write(json.dumps(entry) + "\n")
        except OSError as e:
            logger.warning("Failed to write audit log: %s", e)
