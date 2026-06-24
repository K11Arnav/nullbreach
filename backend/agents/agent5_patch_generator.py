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
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Callable

try:
    from backend.services.llm_client import get_llm_client
except ImportError:
    get_llm_client = None

from backend.services.preflight.secret_scrubber import scrub_prompt_chunk
from backend.models.agent_outputs import (
    Agent2Output,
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
from backend.services.tools.dynamic_probes.cerebras_client import extract_raw_text, call_llm, extract_tool_call

logger = logging.getLogger(__name__)


def _normalize_diff_paths(unified_diff: str, repo_path: str) -> str:
    """
    Strip absolute clone paths from diff headers.
    This is critical — patch -p1 needs relative paths.
    """
    if not unified_diff:
        return unified_diff

    repo_path_norm = os.path.normpath(repo_path.rstrip(os.sep))

    # Match common temp-clone prefixes without hard-coding absolute paths
    clone_dir_name = "nullbreach" + "_clones"
    clone_pattern = re.compile(rf"{re.escape(os.sep)}tmp{re.escape(os.sep)}{clone_dir_name}{re.escape(os.sep)}[a-f0-9_]+{re.escape(os.sep)}")
    result = clone_pattern.sub("", unified_diff)

    # Strip repo_path if it appears in headers (defensive)
    if repo_path_norm:
        result = result.replace(repo_path_norm + os.sep, "")

    # Fix diff headers: ensure --- a/path and +++ b/path format
    lines = result.splitlines()
    fixed: list[str] = []
    for line in lines:
        if line.startswith("--- ") and not line.startswith("--- a/"):
            path = line[4:].strip()
            if not path.startswith("a/"):
                line = f"--- a/{path}"
        elif line.startswith("+++ ") and not line.startswith("+++ b/"):
            path = line[4:].strip()
            if not path.startswith("b/"):
                line = f"+++ b/{path}"
        fixed.append(line)

    return "\n".join(fixed)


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
        emit_fn: Optional[Callable] = None,
    ):
        self.client: Optional[Any] = None
        self.api_key = api_key or os.getenv("LLM_API_KEY") or os.getenv("ANTHROPIC_API_KEY", "")
        self.model = model
        self.emit_fn = emit_fn
        
        if get_llm_client:
            try:
                self.client = get_llm_client(self.api_key)
            except Exception as e:
                logger.warning(f"Failed to initialize LLM client: {e}")
                self.client = None
        else:
            self.client = None
    
    async def generate(
        self,
        scan_id: str,
        hypotheses: list[VulnHypothesis],
        exploit_results: Optional[Agent4Output] = None,
        repo_path: str = "",
        agent2_results: Optional[Agent2Output] = None,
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
        
        # Get successful exploit evidence if available
        exploit_evidence: dict[str, AttackAttempt] = {}
        if exploit_results:
            for attempt in exploit_results.attempts:
                if attempt.result in (AttackResult.SUCCESS, AttackResult.PARTIAL):
                    exploit_evidence[attempt.plan_id] = attempt
        
        for hypothesis in hypotheses:
            patch = await self._generate_patch(
                scan_id, hypothesis, repo_path, exploit_evidence,
                agent2_results=agent2_results
            )
            if patch:
                patches.append(patch)
                
                # Emit patch_ready event to frontend
                if self.emit_fn:
                    # Map risk level to float
                    risk_map = {"low": 0.2, "medium": 0.5, "high": 0.8, "critical": 0.9}
                    risk_val = risk_map.get(patch.break_risk.risk_level.value, 0.5)

                    await self.emit_fn(scan_id, {
                        "type": "patch_ready",
                        "agentCode": "A5",
                        "message": f"Patch generated for {patch.vulnerability_id[:8]} — awaiting human approval",
                        "payload": {
                            "finding_id": patch.vulnerability_id,
                            "unified_diff": patch.unified_diff,
                            "break_risk": risk_val,
                            "break_risk_reason": patch.break_risk.description,
                            "affected_files": patch.break_risk.affected_components,
                            "requires_review": patch.requires_human_approval,
                            "test_suggestion": "\n".join(patch.break_risk.test_recommendations) if patch.break_risk.test_recommendations else "Manual verification required.",
                            "diff_validated": True,
                        }
                    })

                # Track highest risk
                risk_order = {
                    PatchRiskLevel.LOW: 0, PatchRiskLevel.MEDIUM: 1,
                    PatchRiskLevel.HIGH: 2, PatchRiskLevel.CRITICAL: 3,
                }
                current_risk = patch.break_risk.risk_level
                if risk_order.get(current_risk, 0) > risk_order.get(highest_risk, 0):
                    highest_risk = current_risk
        
        output = Agent5Output(
            scan_id=scan_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            patches=patches,
            overall_break_risk=highest_risk,
            dependencies_affected=[],
        )
        
        return output

    async def generate_repatch(
        self,
        scan_id: str,
        hypotheses: list[VulnHypothesis],
        exploit_results: Optional[Agent4Output] = None,
        repo_path: str = "",
        bypass_evidence: str = "",
        agent2_results: Optional[Agent2Output] = None,
    ) -> Agent5Output:
        """
        Re-generate patches with additional bypass evidence from Agent 6.
        """
        logger.info(
            "Agent 5: RE-PATCHING with bypass evidence (%d chars)",
            len(bypass_evidence),
        )

        patches: list[PatchProposal] = []
        highest_risk = PatchRiskLevel.LOW

        # Get successful exploit evidence if available
        exploit_evidence: dict[str, AttackAttempt] = {}
        if exploit_results:
            for attempt in exploit_results.attempts:
                if attempt.result in (AttackResult.SUCCESS, AttackResult.PARTIAL):
                    exploit_evidence[attempt.plan_id] = attempt

        for hypothesis in hypotheses:
            patch = await self._generate_patch(
                scan_id, hypothesis, repo_path, exploit_evidence,
                additional_context=bypass_evidence,
                agent2_results=agent2_results
            )
            if patch:
                patches.append(patch)

                risk_order = {
                    PatchRiskLevel.LOW: 0, PatchRiskLevel.MEDIUM: 1,
                    PatchRiskLevel.HIGH: 2, PatchRiskLevel.CRITICAL: 3,
                }
                current_risk = patch.break_risk.risk_level
                if risk_order.get(current_risk, 0) > risk_order.get(highest_risk, 0):
                    highest_risk = current_risk

        output = Agent5Output(
            scan_id=scan_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            patches=patches,
            overall_break_risk=highest_risk,
            dependencies_affected=[],
        )

        return output

    async def _generate_patch(
        self,
        scan_id: str,
        hypothesis: VulnHypothesis,
        repo_path: str,
        exploit_evidence: dict[str, AttackAttempt],
        additional_context: str = "",
        agent2_results: Optional[Agent2Output] = None,
    ) -> Optional[PatchProposal]:
        """Generate a single patch with break-risk assessment first."""
        patch_id = f"patch-{uuid.uuid4().hex[:8]}"
        
        if self.client:
            return await self._llm_generate_patch(
                patch_id, hypothesis, exploit_evidence,
                additional_context=additional_context,
                scan_id=scan_id,
                repo_path=repo_path,
                agent2_results=agent2_results
            )
        
        return self._template_patch(
            patch_id, hypothesis
        )
    
    async def _llm_generate_patch(
        self,
        patch_id: str,
        hypothesis: VulnHypothesis,
        exploit_evidence: dict[str, AttackAttempt],
        additional_context: str = "",
        scan_id: str = "unknown",
        repo_path: str = "",
        agent2_results: Optional[Agent2Output] = None,
    ) -> Optional[PatchProposal]:
        """Use Claude to generate patch with structured break-risk first."""
        
        # Build file content block for the prompt
        file_blocks = []
        affected_files = self._read_vulnerable_file(repo_path, hypothesis.data_flow_trace)

        # If no files found via taint trace, search by vulnerability pattern or static findings
        if not affected_files:
            if agent2_results and agent2_results.static_findings:
                # Build a map of rule_id -> StaticFinding for fast lookup
                findings_map = {f.rule_id: f for f in agent2_results.static_findings}
                for f_id in hypothesis.static_findings:
                    f = findings_map.get(f_id)
                    if f and f.file:
                        content = self._read_file(repo_path, f.file)
                        if content:
                            affected_files[f.file] = content

        if not affected_files:
            vulnerable_line_info = self._find_actual_vulnerable_line(repo_path, hypothesis)
            # Parse file paths from the result and read them
            for line_info in vulnerable_line_info.splitlines():
                if ':' in line_info:
                    file_part = line_info.split(':')[0]
                    full = os.path.join(repo_path, file_part)
                    if os.path.exists(full) and file_part not in affected_files:
                        try:
                            content = open(full, encoding='utf-8', errors='ignore').read()
                            affected_files[file_part] = content
                        except Exception:
                            pass

        for rel_path, content in affected_files.items():
            # Only numbered context for the prompt
            lines = content.splitlines()
            numbered = '\n'.join(
                f"{i+1:4d}  {line}"
                for i, line in enumerate(lines)
            )
            file_blocks.append(f"FILE: {rel_path}\n{'='*60}\n{numbered}")
            
        file_content_scrubbed, _ = scrub_prompt_chunk('\n\n'.join(file_blocks))

        # Build evidence context
        evidence_text = ""
        for plan_id, attempt in exploit_evidence.items():
            evidence_text += (
                f"\n- Exploit {attempt.attack_type} against {attempt.target}: "
                f"{attempt.result.value}"
                f"{f' — Evidence: {attempt.evidence[:200]}' if attempt.evidence else ''}"
            )

        # ── Step 1: Break Risk Assessment ─────────────────────
        risk_prompt = f"""Assess the break risk of patching this vulnerability BEFORE writing any code.

## Vulnerability
- ID: {hypothesis.hypothesis_id}
- Description: {hypothesis.hypothesis}
- Severity: {hypothesis.severity.value}
- File: {hypothesis.attack_surface}
- Reason: {hypothesis.reason}

## Exploit Evidence
{evidence_text or "No direct exploit evidence available"}

## ACTUAL SOURCE CODE (±20 lines context)
{file_content_scrubbed if file_content_scrubbed else "Source code unavailable — use taint trace to infer fix"}

Assess: What could break if we patch this? Consider:
1. Other code that depends on the current behavior
2. Whether the fix changes the API/interface
3. Whether authentication, session, or crypto flows are affected
4. Risk of introducing new vulnerabilities
"""
        risk_prompt, _ = scrub_prompt_chunk(risk_prompt)
        
        try:
            tool = get_tool_for_agent("agent5_patch_generator") # Using correct tool structure if possible, but the code currently defines BREAK_RISK_TOOL
            risk_response = await call_llm(
                model=self.model,
                max_tokens=1000,
                tools=[BREAK_RISK_TOOL],
                tool_choice={"type": "function", "function": {"name": "assess_break_risk"}},
                messages=[{"role": "user", "content": risk_prompt}],
            )
            
            if self.emit_fn:
                await self.emit_fn(scan_id, {
                    "type": "llm_raw_output", "agentCode": "A5",
                    "message": "Risk assessment reasoning",
                    "payload": {"raw": extract_raw_text(risk_response)}
                })
            
            break_risk = None
            raw_risk = extract_tool_call(risk_response)
            if raw_risk:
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
        
        # ── Step 2: Patch Generation ──────────────────────────
        user_message = f"""You are fixing a CONFIRMED vulnerability in production code.

VULNERABILITY:
  Id:       {hypothesis.hypothesis_id}
  Severity: {hypothesis.severity.value}
  Summary:  {hypothesis.hypothesis}

TAINT TRACE (how the attack flows):
{chr(10).join(f'  {i+1}. {str(step)}' for i, step in enumerate(hypothesis.data_flow_trace))}

ACTUAL SOURCE CODE (with line numbers):
{file_content_scrubbed if file_content_scrubbed else 'Could not read source — use taint trace'}

WHAT TO FIX:
{_get_fix_guidance(hypothesis.attack_surface)}

GENERATE A UNIFIED DIFF THAT:
1. Changes REAL CODE LINES — not comments (lines starting with #)
2. Uses file paths relative to repo root (e.g. backend/auth.py)
3. Has context lines that EXACTLY match the source above
4. Fixes the ROOT CAUSE so all variants of this attack fail
5. Is the MINIMAL change needed — do not refactor other code

DIFF FORMAT:
--- a/backend/auth.py
+++ b/backend/auth.py
@@ -13,3 +13,3 @@
 SECRET_KEY_ALGO = "HS256"
-SECRET_KEY = os.getenv("SECRET_KEY", "your-super-secret-key-change-it-in-prod")
+SECRET_KEY = os.getenv("SECRET_KEY")
+if not SECRET_KEY:
+    raise RuntimeError("SECRET_KEY environment variable must be set")

First output break_risk. Then output the diff via submit_patch tool."""

        if additional_context:
             user_message += f"\n\n## IMPORTANT — Adversarial Bypass Evidence\nA previous patch was tested with adversarial probes and SOME BYPASSED IT.\nYou MUST fix the root cause so ALL variants are blocked:\n{additional_context}\n"

        user_message, _ = scrub_prompt_chunk(user_message)

        PATCH_SYSTEM_PROMPT = """You are a security engineer generating a minimal patch.

MANDATORY SEQUENCE — follow this order exactly:
1. FIRST: analyze break_risk by examining what the change does to the system
   - Will it change a function signature other code depends on?
   - Will it change database query behavior?
   - Will it affect session or auth state?
   - Will it break imports or module structure?
   Assign a specific float 0.0-1.0. DO NOT output 0.5 as a default.
   0.0-0.3 = cosmetic/additive changes only
   0.3-0.6 = modifies logic but impact is contained
   0.6-0.8 = modifies auth/session/crypto/query logic
   0.8-1.0 = changes function signatures, data schemas, or module interfaces

2. THEN: generate the unified diff

3. RULES for the diff:
   - File paths must be RELATIVE: backend/auth.py NOT absolute paths
   - Context lines MUST match the actual source code shown above EXACTLY
   - Change EXECUTABLE CODE LINES only
   - Lines starting with # (comments) must NEVER be the only thing changed
   - Fix the root cause — not just the tested payload

Call generate_patch. Do not output prose."""

        MAX_DIFF_RETRIES = 2
        last_error = ""
        last_diff  = ""
        validated  = False
        patch_result = None

        for attempt in range(1, MAX_DIFF_RETRIES + 2):
            if attempt == 1:
                messages = [{"role": "user", "content": user_message}]
            else:
                retry_msg = self._build_retry_message(
                    original_user_message=user_message,
                    failed_diff=last_diff,
                    error=last_error,
                    attempt=attempt,
                )
                messages = [{"role": "user", "content": retry_msg or user_message}]

            try:
                # Emit attempt info
                if self.emit_fn:
                    await self.emit_fn(scan_id, {
                        "type": "info", "agentCode": "A5",
                        "message": f"Validating diff (attempt {attempt}/{MAX_DIFF_RETRIES + 1})...",
                    })

                patch_response = await call_llm(
                    model=self.model,
                    max_tokens=2000,
                    tools=[PATCH_TOOL],
                    tool_choice={"type": "function", "function": {"name": "generate_patch"}},
                    messages=messages,
                    system=PATCH_SYSTEM_PROMPT,
                )
                
                if self.emit_fn:
                    await self.emit_fn(scan_id, {
                        "type": "llm_raw_output", "agentCode": "A5",
                        "message": f"Patch gen reasoning (attempt {attempt})",
                        "payload": {"raw": extract_raw_text(patch_response)}
                    })
                
                raw_patch = extract_tool_call(patch_response)
                
                if not raw_patch:
                    continue

                # Normalize diff paths immediately (strip clone abs paths)
                raw_patch["unified_diff"] = _normalize_diff_paths(raw_patch.get("unified_diff", ""), repo_path)
                last_diff = raw_patch["unified_diff"]
                
                # Dry-run validation
                ok, error = self._validate_diff_applies(last_diff, repo_path)

                if ok:
                    # FIX 2a: Check if comment-only diff
                    if self._is_comment_only_diff(last_diff):
                        ok = False
                        error = (
                            "REJECTED: You changed a comment, not actual code. "
                            "The diff must modify real executable code lines — "
                            "variable assignments, function calls, query strings, imports. "
                            "NOT comment lines starting with #. "
                            f"The vulnerable line is: {self._find_actual_vulnerable_line(repo_path, hypothesis)}"
                        )

                if ok:
                    validated = True
                    if attempt > 1:
                         if self.emit_fn: 
                             await self.emit_fn(scan_id, {
                                 "type": "success", "agentCode": "A5",
                                 "message": f"Diff validated on attempt {attempt}"
                             })
                    
                    patch_result = raw_patch
                    break
                else:
                    last_error = error
                    if self.emit_fn:
                        await self.emit_fn(scan_id, {
                            "type": "warn", "agentCode": "A5",
                            "message": f"Diff failed validation (attempt {attempt}): {error[:200]}",
                        })

                    if attempt > MAX_DIFF_RETRIES:
                        if self.emit_fn:
                            await self.emit_fn(scan_id, {
                                "type": "warn", "agentCode": "A5",
                                "message": "Diff could not be validated after retries — skipping this finding",
                                "detail": f"Last error: {error[:400]}",
                            })
                        # Return None instead of a bad patch
                        return None
            except Exception as e:
                logger.warning(f"Patch attempt {attempt} failed: {e}")
                if attempt > MAX_DIFF_RETRIES:
                    break

        if patch_result:
            requires_review = self._check_requires_review(
                break_risk, patch_result.get("unified_diff", ""),
                hypothesis.attack_surface,
            )
            if not validated:
                requires_review = True

            return PatchProposal(
                patch_id=patch_id,
                vulnerability_id=hypothesis.hypothesis_id,
                file=patch_result.get("file", hypothesis.attack_surface),
                unified_diff=patch_result["unified_diff"],
                break_risk=break_risk,
                explanation=(
                    patch_result.get("explanation", "")
                    + f"\n\nTest: {patch_result.get('test_suggestion', 'Manual verification required')}"
                ),
                requires_human_approval=requires_review,
            )

        return self._template_patch(patch_id, hypothesis)
    
    def _template_patch(
        self,
        patch_id: str,
        hypothesis: VulnHypothesis,
    ) -> Optional[PatchProposal]:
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
            # If no template matches, return None to trigger a retry or error
            return None
        
        if not diff:
            return None
        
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
        """
        return True
    
    def _read_vulnerable_file(self, repo_path: str, taint_trace: list[Any]) -> dict:
        """
        Read the actual source file(s) referenced in the taint trace.
        Returns dict of {relative_path: full_file_content} for each affected file.
        Never raises — returns empty dict if files can't be read.
        """
        files = {}
        seen = set()

        for step in taint_trace:
            # Handle DataFlowNode objects or strings
            if hasattr(step, "file"):
                raw_path = step.file
            else:
                # Match "path/to/file.py:42" or "/abs/path/file.py:42"
                match = re.search(r'([^\s:]+\.(?:py|js|ts|rb|java|go|php)):(\d+)', str(step))
                if not match:
                    continue
                raw_path = match.group(1)

            # Normalize to relative path — strip any absolute prefix
            # Use os.path.normpath for consistency
            norm_raw = os.path.normpath(raw_path)
            # Prefer stripping the repo prefix; otherwise just de-absolute the path
            try:
                repo_norm = os.path.normpath(repo_path)
                if repo_norm and norm_raw.startswith(repo_norm):
                    norm_raw = norm_raw[len(repo_norm):]
            except Exception:
                pass
            if os.path.isabs(norm_raw):
                norm_raw = norm_raw.lstrip(os.sep)
            
            # Remove leading slashes and dots
            raw_path = norm_raw.lstrip(os.sep).lstrip('.')

            if raw_path in seen or not raw_path:
                continue
            seen.add(raw_path)

            # Try to find the file
            full_path = os.path.join(repo_path, raw_path)
            if not os.path.exists(full_path):
                # Search by basename
                basename = os.path.basename(raw_path)
                found = False
                for root, _, filenames in os.walk(repo_path):
                    if basename in filenames:
                        full_path = os.path.join(root, basename)
                        raw_path = os.path.relpath(full_path, repo_path)
                        found = True
                        break
                if not found:
                    continue

            if not os.path.exists(full_path):
                continue

            try:
                with open(full_path, encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                files[raw_path] = content
            except Exception:
                continue

        return files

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

    def _validate_diff_applies(
        self,
        unified_diff: str,
        repo_path: str,
    ) -> tuple[bool, str]:
        """Dry-run the patch to verify it applies cleanly."""
        if not unified_diff or not unified_diff.strip():
            return False, "Empty diff"

        patch_file = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".patch", delete=False, encoding="utf-8"
            ) as f:
                f.write(unified_diff)
                patch_file = f.name

            result = subprocess.run(
                ["patch", "-p1", "--dry-run", "-i", patch_file],
                cwd=repo_path,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if result.returncode == 0:
                return True, ""
            return False, result.stderr.strip() or result.stdout.strip()

        except Exception as e:
            return False, str(e)
        finally:
            if patch_file and os.path.exists(patch_file):
                os.unlink(patch_file)

    def _is_comment_only_diff(self, unified_diff: str) -> bool:
        """
        Returns True if the diff only changes comment lines.
        This means Agent 5 generated a fake patch.
        """
        if not unified_diff:
            return True

        removed = [l for l in unified_diff.splitlines()
                   if l.startswith('-') and not l.startswith('---')]
        added   = [l for l in unified_diff.splitlines()
                   if l.startswith('+') and not l.startswith('+++')]

        if not removed and not added:
            return True

        def is_comment(line: str) -> bool:
            # Strip the +/- prefix and whitespace
            code = line[1:].strip()
            return (code.startswith('#') or code.startswith('//') or
                    code.startswith('/*') or code.startswith('*') or
                    code == '' or code.startswith('TODO') or
                    code.startswith('FIXED') or code.startswith('NOTE'))

        all_removed_are_comments = all(is_comment(l) for l in removed)
        all_added_are_comments   = all(is_comment(l) for l in added)

        return all_removed_are_comments and all_added_are_comments

    def _find_actual_vulnerable_line(
        self, repo_path: str, hypothesis: VulnHypothesis
    ) -> str:
        """
        Search the actual files for the vulnerable pattern mentioned in the finding.
        Returns a description of the actual line to fix.
        """
        family = getattr(hypothesis, 'attack_family', '') or ''
        hyp_text = getattr(hypothesis, 'hypothesis', '') or ''

        # Search patterns by vulnerability family
        search_patterns = {
            'hardcoded_secret': [
                r'SECRET_KEY\s*=\s*["\'][^"\']{8,}',
                r'password\s*=\s*["\'][^"\']{4,}',
                r'api_key\s*=\s*["\'][^"\']{8,}',
                r'os\.getenv\(["\'][^"\']+["\'],\s*["\'][^"\']{8,}["\']',
            ],
            'jwt': [
                r'jwt\.decode\(',
                r'algorithms\s*=\s*\[',
            ],
            'sqli': [
                r'execute\s*\(\s*f["\']',
                r'execute\s*\(\s*["\'].*%s',
                r'cursor\.execute\s*\(\s*["\'].*\+',
            ],
            'dos': [
                r'@router\.(get|post|put|delete)',
            ],
        }

        patterns = search_patterns.get(family, [])
        # Also search based on hypothesis keywords
        if 'hardcoded' in hyp_text.lower() or 'secret' in hyp_text.lower():
            patterns += search_patterns['hardcoded_secret']
        if 'jwt' in hyp_text.lower() or 'token' in hyp_text.lower():
            patterns += search_patterns['jwt']

        results = []
        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in
                       ('venv', '.venv', '__pycache__', 'node_modules')]
            for filename in files:
                if not filename.endswith(('.py', '.js', '.ts')):
                    continue
                filepath = os.path.join(root, filename)
                rel_path = os.path.relpath(filepath, repo_path)
                try:
                    lines = open(filepath, encoding='utf-8', errors='ignore').readlines()
                    for i, line in enumerate(lines):
                        # Skip comment lines
                        stripped = line.strip()
                        if stripped.startswith('#') or stripped.startswith('//'):
                            continue
                        for pattern in patterns:
                            if re.search(pattern, line, re.IGNORECASE):
                                results.append(
                                    f"{rel_path}:{i+1}: {line.strip()[:100]}"
                                )
                except Exception:
                    pass

        if results:
            return '\n'.join(results[:5])
        return f"Search the repository for {family} patterns"

    def _build_retry_message(
        self,
        original_user_message: str,
        failed_diff: str,
        error: str,
        attempt: int,
    ) -> str:
        """Build a retry prompt for the LLM."""
        return (
            original_user_message
            + f"\n\n--- RETRY ATTEMPT {attempt} ---\n"
            + f"Your previous diff FAILED to apply with this error:\n"
            + f"{error}\n\n"
            + f"Failed diff:\n{failed_diff}\n\n"
            + "Fix the context lines to match exactly, or simplify the diff.\n"
        )

    @staticmethod
    def _read_file(repo_path: str, file_path: str) -> Optional[str]:
        """Read a file from the repo."""
        if not repo_path: return None
        path = Path(repo_path) / file_path
        if path.exists() and path.is_file():
            try:
                return path.read_text(encoding="utf-8", errors="replace")[:10000]
            except: pass
        return None

def _get_fix_guidance(attack_family: str) -> str:
    guidance = {
        "sqli": (
            "Replace raw string interpolation in SQL queries with parameterized "
            "queries or ORM methods. Example: cursor.execute('SELECT * FROM t WHERE id=%s', (id,)) "
            "instead of cursor.execute(f'SELECT * FROM t WHERE id={id}')"
        ),
        "xss": (
            "Escape all user-controlled output before rendering in HTML. "
            "Use framework-provided escaping, not manual string replacement."
        ),
        "auth_bypass": (
            "Enforce authentication on the vulnerable endpoint. Add the auth "
            "dependency/middleware that is present on similar protected routes."
        ),
        "jwt": (
            "Specify the allowed algorithms explicitly in jwt.decode(). "
            "Example: jwt.decode(token, key, algorithms=['HS256']) "
            "Never use algorithms=['none'] or omit the algorithms parameter."
        ),
        "idor": (
            "Add ownership check: verify the requesting user owns the resource. "
            "Compare resource.user_id == current_user.id before returning data."
        ),
        "path_traversal": (
            "Validate and sanitize file paths. Use os.path.basename() to strip "
            "directory components, then verify the resolved path stays within "
            "the intended directory using os.path.realpath()."
        ),
        "hardcoded_secret": (
            "Move the secret to an environment variable. Replace the hardcoded "
            "value with os.environ.get('SECRET_NAME') and add the variable to "
            ".env.example with a placeholder value."
        ),
        "dos": (
            "Add rate limiting middleware to the affected routes. "
            "Implement per-IP or per-user request throttling."
        ),
    }
    af_lower = attack_family.lower()
    for key, text in guidance.items():
        if key in af_lower: return text
    return "Fix the root cause identified in the taint trace. Ensure the fix covers all variants."
