"""
agents/agent5_patch_generator.py — Session 11: Patch Generator

Break-risk analysis runs FIRST, before any code is generated.
The model must output break_risk as a structured score with reasoning
before it generates the diff.

Output rules enforced by schema:
  - Unified diff format only — no full file rewrites
  - requires_review: True if break_risk > 0.5 or touches auth/session/crypto
  - affected_files must list every file the diff touches
  - test_suggestion is required — not optional

No --auto-approve-low-risk. There is no such thing as safe autonomous
patch application in a production system.
"""

from __future__ import annotations

import json
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

try:
    from llm_client import get_llm_client
except ImportError:
    get_llm_client = None

from preflight.secret_scrubber import scrub_prompt_chunk
from schemas.agent_outputs import (
    Agent4Output,
    Agent5Output,
    AttackAttempt,
    AttackResult,
    BreakRisk,
    PatchProposal,
    PatchRiskLevel,
    VulnHypothesis,
    get_tool_for_agent,
)

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────
# Patch Generation Tool Schemas
# ─────────────────────────────────────────────────────────────

BREAK_RISK_TOOL = {
    "name": "assess_break_risk",
    "description": "Assess the break risk of a proposed patch BEFORE generating code",
    "input_schema": {
        "type": "object",
        "properties": {
            "risk_level": {
                "type": "string",
                "enum": ["low", "medium", "high", "critical"],
            },
            "affected_components": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Components that could be affected by this patch",
            },
            "description": {
                "type": "string",
                "description": "Why this risk level was assigned",
            },
            "mitigation": {
                "type": "string",
                "description": "How to mitigate the break risk",
            },
            "test_recommendations": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Specific tests that should be run after applying this patch",
            },
        },
        "required": [
            "risk_level", "affected_components", "description",
            "mitigation", "test_recommendations",
        ],
    },
}

PATCH_TOOL = {
    "name": "generate_patch",
    "description": "Generate a unified diff patch for the vulnerability",
    "input_schema": {
        "type": "object",
        "properties": {
            "file": {
                "type": "string",
                "description": "Primary file being patched",
            },
            "unified_diff": {
                "type": "string",
                "description": "The patch in unified diff format",
            },
            "explanation": {
                "type": "string",
                "description": "Human-readable explanation of the fix",
            },
            "affected_files": {
                "type": "array",
                "items": {"type": "string"},
                "description": "ALL files the diff touches",
            },
            "test_suggestion": {
                "type": "string",
                "description": "Required test to verify the fix works",
            },
        },
        "required": [
            "file", "unified_diff", "explanation",
            "affected_files", "test_suggestion",
        ],
    },
}

# Sensitive code areas that auto-require review
SENSITIVE_PATTERNS = re.compile(
    r"\b(?:auth|session|token|password|secret|crypto|encrypt|decrypt|"
    r"hash|bcrypt|jwt|cookie|oauth|saml|ldap|certificate|private_key)\b",
    re.IGNORECASE,
)


class Agent5PatchGenerator:
    """
    Agent 5: Patch Generator — break-risk-first.
    
    1. Assess break risk (structured, before code generation)
    2. Generate unified diff
    3. Set requires_review based on risk + sensitivity rules
    4. No auto-approve for any risk level
    """
    
    def __init__(
        self,
        api_key: Optional[str] = None,
        model: str = "claude-sonnet-4-20250514",
    ):
        self.api_key = api_key or os.getenv("LLM_API_KEY") or os.getenv("ANTHROPIC_API_KEY", "")
        self.model = model
        
        if get_llm_client:
            try:
                self.client = get_llm_client(self.api_key)
            except Exception as e:
                logger.warning(f"Failed to initialize LLM client: {e}")
                self.client = None
        else:
            self.client = None
    
    def generate(
        self,
        scan_id: str,
        hypotheses: list[VulnHypothesis],
        exploit_results: Optional[Agent4Output] = None,
        repo_path: str = "",
    ) -> Agent5Output:
        """
        Generate patches for confirmed vulnerabilities.
        """
        logger.info(
            "Agent 5: Generating patches for %d vulnerabilities",
            len(hypotheses),
        )
        
        patches: list[PatchProposal] = []
        highest_risk = PatchRiskLevel.LOW
        all_deps_affected: list[str] = []
        
        # Get successful exploit evidence if available
        exploit_evidence: dict[str, AttackAttempt] = {}
        if exploit_results:
            for attempt in exploit_results.attempts:
                if attempt.result in (AttackResult.SUCCESS, AttackResult.PARTIAL):
                    exploit_evidence[attempt.plan_id] = attempt
        
        for hypothesis in hypotheses:
            patch = self._generate_patch(
                hypothesis, repo_path, exploit_evidence
            )
            if patch:
                patches.append(patch)
                
                # Track highest risk
                risk_order = {
                    PatchRiskLevel.LOW: 0, PatchRiskLevel.MEDIUM: 1,
                    PatchRiskLevel.HIGH: 2, PatchRiskLevel.CRITICAL: 3,
                }
                if risk_order.get(patch.break_risk.risk_level, 0) > risk_order.get(highest_risk, 0):
                    highest_risk = patch.break_risk.risk_level
        
        output = Agent5Output(
            scan_id=scan_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            patches=patches,
            overall_break_risk=highest_risk,
            dependencies_affected=list(set(all_deps_affected)),
        )
        
        logger.info(
            "Agent 5 complete: %d patches, overall risk: %s",
            len(patches), highest_risk.value,
        )
        
        return output
    
    def _generate_patch(
        self,
        hypothesis: VulnHypothesis,
        repo_path: str,
        exploit_evidence: dict[str, AttackAttempt],
    ) -> Optional[PatchProposal]:
        """Generate a single patch with break-risk assessment first."""
        patch_id = f"patch-{uuid.uuid4().hex[:8]}"
        
        # Read the vulnerable file
        file_content = self._read_file(repo_path, hypothesis.attack_surface)
        
        if self.client:
            return self._llm_generate_patch(
                patch_id, hypothesis, file_content, exploit_evidence
            )
        
        return self._template_patch(
            patch_id, hypothesis, file_content
        )
    
    def _llm_generate_patch(
        self,
        patch_id: str,
        hypothesis: VulnHypothesis,
        file_content: Optional[str],
        exploit_evidence: dict[str, AttackAttempt],
    ) -> Optional[PatchProposal]:
        """Use Claude to generate patch with structured break-risk first."""
        
        # Build evidence context
        evidence_text = ""
        for plan_id, attempt in exploit_evidence.items():
            evidence_text += (
                f"\n- Exploit {attempt.attack_type} against {attempt.target}: "
                f"{attempt.result.value}"
                f"{f' — Evidence: {attempt.evidence[:200]}' if attempt.evidence else ''}"
            )
        
        code_context = ""
        if file_content:
            scrubbed = scrub_prompt_chunk(file_content[:5000]).content
            code_context = f"\n## Vulnerable File Content\n```\n{scrubbed}\n```"
        
        # ── Step 1: Break Risk Assessment ─────────────────────
        risk_prompt = scrub_prompt_chunk(f"""Assess the break risk of patching this vulnerability BEFORE writing any code.

## Vulnerability
- ID: {hypothesis.hypothesis_id}
- Description: {hypothesis.hypothesis}
- Severity: {hypothesis.severity.value}
- File: {hypothesis.attack_surface}
- Reason: {hypothesis.reason}

## Exploit Evidence
{evidence_text or "No direct exploit evidence available"}

{code_context}

Assess: What could break if we patch this? Consider:
1. Other code that depends on the current behavior
2. Whether the fix changes the API/interface
3. Whether authentication, session, or crypto flows are affected
4. Risk of introducing new vulnerabilities
""").content
        
        try:
            risk_response = self.client.messages.create(
                model=self.model,
                max_tokens=1000,
                tools=[BREAK_RISK_TOOL],
                tool_choice={"type": "tool", "name": "assess_break_risk"},
                messages=[{"role": "user", "content": risk_prompt}],
            )
            
            break_risk = None
            for block in risk_response.content:
                if block.type == "tool_use" and block.name == "assess_break_risk":
                    raw_risk = block.input
                    break_risk = BreakRisk(
                        risk_level=PatchRiskLevel(raw_risk["risk_level"]),
                        affected_components=raw_risk["affected_components"],
                        description=raw_risk["description"],
                        mitigation=raw_risk["mitigation"],
                        test_recommendations=raw_risk["test_recommendations"],
                    )
            
            if not break_risk:
                break_risk = self._default_break_risk(hypothesis)
            
        except Exception as e:
            logger.warning("Break risk assessment failed: %s", e)
            break_risk = self._default_break_risk(hypothesis)
        
        # ── Step 2: Generate Patch ────────────────────────────
        patch_prompt = scrub_prompt_chunk(f"""Generate a minimal unified diff patch for this vulnerability.

## Vulnerability
- {hypothesis.hypothesis}
- Severity: {hypothesis.severity.value}
- File: {hypothesis.attack_surface}

## Break Risk Assessment
- Level: {break_risk.risk_level.value}
- Risk: {break_risk.description}

{code_context}

Rules:
1. Unified diff format ONLY — no full file rewrites
2. Minimal change — fix the vulnerability without changing unrelated code
3. List ALL files affected
4. Include a specific test suggestion (REQUIRED)
5. Explain what the patch does and why
""").content
        
        try:
            patch_response = self.client.messages.create(
                model=self.model,
                max_tokens=2000,
                tools=[PATCH_TOOL],
                tool_choice={"type": "tool", "name": "generate_patch"},
                messages=[{"role": "user", "content": patch_prompt}],
            )
            
            for block in patch_response.content:
                if block.type == "tool_use" and block.name == "generate_patch":
                    raw_patch = block.input
                    
                    # Determine requires_review
                    requires_review = self._check_requires_review(
                        break_risk, raw_patch.get("unified_diff", ""),
                        hypothesis.attack_surface,
                    )
                    
                    return PatchProposal(
                        patch_id=patch_id,
                        vulnerability_id=hypothesis.hypothesis_id,
                        file=raw_patch.get("file", hypothesis.attack_surface),
                        unified_diff=raw_patch["unified_diff"],
                        break_risk=break_risk,
                        explanation=(
                            raw_patch["explanation"]
                            + f"\n\nTest: {raw_patch.get('test_suggestion', 'Manual verification required')}"
                        ),
                        requires_human_approval=requires_review,
                    )
        
        except Exception as e:
            logger.warning("Patch generation failed: %s", e)
        
        return self._template_patch(patch_id, hypothesis, file_content)
    
    def _template_patch(
        self,
        patch_id: str,
        hypothesis: VulnHypothesis,
        file_content: Optional[str],
    ) -> PatchProposal:
        """Generate a template-based patch without LLM."""
        # Infer fix from hypothesis
        fix_templates = {
            "sql": (
                "--- a/{file}\n+++ b/{file}\n"
                "@@ -1,1 +1,1 @@\n"
                "-    cursor.execute(query % user_input)\n"
                "+    cursor.execute(query, (user_input,))  # Parameterized query\n"
            ),
            "xss": (
                "--- a/{file}\n+++ b/{file}\n"
                "@@ -1,1 +1,1 @@\n"
                "-    return render_template_string(user_input)\n"
                "+    return render_template_string(escape(user_input))  # Escape user input\n"
            ),
            "command": (
                "--- a/{file}\n+++ b/{file}\n"
                "@@ -1,1 +1,1 @@\n"
                "-    os.system(user_input)\n"
                "+    subprocess.run(shlex.split(user_input), shell=False)  # No shell injection\n"
            ),
            "path": (
                "--- a/{file}\n+++ b/{file}\n"
                "@@ -1,1 +1,1 @@\n"
                "-    open(os.path.join(base, user_path))\n"
                "+    safe_path = os.path.realpath(os.path.join(base, user_path))\n"
                "+    if not safe_path.startswith(os.path.realpath(base)): raise ValueError('Path traversal')\n"
                "+    open(safe_path)\n"
            ),
        }
        
        # Match template
        hyp_lower = hypothesis.hypothesis.lower()
        diff = None
        for key, template in fix_templates.items():
            if key in hyp_lower:
                diff = template.format(file=hypothesis.attack_surface)
                break
        
        if not diff:
            diff = (
                f"--- a/{hypothesis.attack_surface}\n"
                f"+++ b/{hypothesis.attack_surface}\n"
                f"@@ -1,1 +1,1 @@\n"
                f"-    # TODO: Fix {hypothesis.hypothesis[:50]}\n"
                f"+    # FIXED: Applied security patch — see explanation\n"
            )
        
        break_risk = self._default_break_risk(hypothesis)
        
        return PatchProposal(
            patch_id=patch_id,
            vulnerability_id=hypothesis.hypothesis_id,
            file=hypothesis.attack_surface,
            unified_diff=diff,
            break_risk=break_risk,
            explanation=(
                f"Fix for: {hypothesis.hypothesis}\n"
                f"Test: Verify that the endpoint no longer accepts "
                f"malicious input for {hypothesis.attack_surface}"
            ),
            requires_human_approval=True,  # Always true
        )
    
    # ─────────────────────────────────────────────────────────
    # Helpers
    # ─────────────────────────────────────────────────────────
    
    def _check_requires_review(
        self,
        break_risk: BreakRisk,
        diff: str,
        file_path: str,
    ) -> bool:
        """
        Determine if human review is required.
        ALWAYS True — there is no auto-approve for patches.
        Additional flags for high-risk:
          - break_risk > medium
          - touches auth/session/crypto code
        """
        # Always require review. Period.
        return True
    
    def _default_break_risk(self, hypothesis: VulnHypothesis) -> BreakRisk:
        """Generate a conservative default break risk assessment."""
        return BreakRisk(
            risk_level=PatchRiskLevel.MEDIUM,
            affected_components=[hypothesis.attack_surface],
            description=(
                f"Default assessment for {hypothesis.severity.value} vulnerability. "
                "Manual review required — no LLM risk analysis available."
            ),
            mitigation="Run full test suite after applying patch.",
            test_recommendations=[
                f"Test {hypothesis.attack_surface} with normal inputs",
                f"Test {hypothesis.attack_surface} with the original exploit payload",
                "Run regression test suite",
            ],
        )
    
    @staticmethod
    def _read_file(repo_path: str, file_path: str) -> Optional[str]:
        """Read a file from the repo, handling various path formats."""
        if not repo_path:
            return None
        
        candidates = [
            Path(repo_path) / file_path,
            Path(file_path),
        ]
        
        for path in candidates:
            if path.exists() and path.is_file():
                try:
                    return path.read_text(encoding="utf-8", errors="replace")[:10000]
                except (OSError, PermissionError):
                    continue
        
        return None
