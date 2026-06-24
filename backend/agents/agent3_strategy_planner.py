"""
agents/agent3_strategy_planner.py — Session 9: Strategy Planner

Input: approved findings from Agent 2 triage + enriched attack_memory.

Weighted penalty scoring for strategy selection — penalizes entire attack
families that have failed multiple times, with different weights for
infra-blocked vs genuine non-vulns.

Confidence gate: exploitability_confidence below 0.4 → gather_more_context
rather than proceeding to exploit. Prevents wasting loop cycles on weak hypotheses.
"""

from __future__ import annotations

import json
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Optional, Callable

try:
    from backend.services.llm_client import get_llm_client
except ImportError:
    get_llm_client = None

from backend.services.memory.attack_memory import AttackMemoryStore
from backend.services.preflight.secret_scrubber import scrub_prompt_chunk
from backend.models.agent_outputs import (
    Agent2Output,
    Agent3Output,
    ConfidenceScore,
    ExploitPlan,
    ExploitStep,
    TriageDecision,
    TriageItem,
    VulnHypothesis,
    get_tool_for_agent,
)
from backend.services.tools.dynamic_probes.cerebras_client import call_llm, extract_tool_call, extract_raw_text

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────
# Default Attack Family Templates
# ─────────────────────────────────────────────────────────────

ATTACK_TEMPLATES: dict[str, dict[str, Any]] = {
    "sqli": {
        "steps": [
            {"action": "Send single-quote probe", "tool": "httpx", "expected": "SQL error in response"},
            {"action": "Send UNION SELECT probe", "tool": "httpx", "expected": "Column data leakage"},
            {"action": "Attempt boolean-based blind injection", "tool": "httpx", "expected": "Response time difference"},
        ],
        "noise_level": "medium",
    },
    "xss": {
        "steps": [
            {"action": "Send reflected XSS probe (<script>)", "tool": "httpx", "expected": "Unescaped script tag in response"},
            {"action": "Send event handler probe (onerror=)", "tool": "httpx", "expected": "Event handler in response"},
            {"action": "Test DOM-based XSS vector", "tool": "httpx", "expected": "Client-side execution"},
        ],
        "noise_level": "low",
    },
    "auth_bypass": {
        "steps": [
            {"action": "Test endpoint without auth header", "tool": "httpx", "expected": "200 OK without auth"},
            {"action": "Test JWT with algorithm=none", "tool": "httpx", "expected": "Valid response with forged token"},
            {"action": "Test IDOR with different user ID", "tool": "httpx", "expected": "Unauthorized data access"},
        ],
        "noise_level": "low",
    },
    "ssrf": {
        "steps": [
            {"action": "Send internal URL probe (127.0.0.1)", "tool": "httpx", "expected": "Internal service response"},
            {"action": "Send cloud metadata URL", "tool": "httpx", "expected": "AWS/GCP metadata in response"},
        ],
        "noise_level": "medium",
    },
    "rce": {
        "steps": [
            {"action": "Send command injection probe (;id)", "tool": "httpx", "expected": "uid= in response"},
            {"action": "Test template injection ({{7*7}})", "tool": "httpx", "expected": "49 in response"},
        ],
        "noise_level": "high",
    },
    "path_traversal": {
        "steps": [
            {"action": "Send ../../../etc/passwd probe", "tool": "httpx", "expected": "root: in response"},
            {"action": "Send URL-encoded path traversal", "tool": "httpx", "expected": "File contents in response"},
        ],
        "noise_level": "low",
    },
    "insecure_deserialization": {
        "steps": [
            {"action": "Send crafted pickle payload", "tool": "httpx", "expected": "Unexpected behavior or error"},
            {"action": "Send YAML deserialization probe", "tool": "httpx", "expected": "Code execution indicator"},
        ],
        "noise_level": "high",
    },
}

# Map from common risk patterns to attack families
PATTERN_TO_FAMILY = {
    "sql_injection": "sqli",
    "command_injection": "rce",
    "path_traversal": "path_traversal",
    "xss": "xss",
    "insecure_deserialization": "insecure_deserialization",
    "hardcoded_secret": "auth_bypass",
    "insecure_crypto": "auth_bypass",
    "ssrf": "ssrf",
}


class Agent3StrategyPlanner:
    """
    Agent 3: Strategy Planner with memory-weighted scoring.
    
    Uses attack memory to avoid repeating failed strategies and
    penalize entire attack families that have consistently failed.
    """
    
    def __init__(
        self,
        memory: AttackMemoryStore,
        api_key: Optional[str] = None,
        model: str = "claude-sonnet-4-20250514",
        min_exploitability: float = 0.4,
    ):
        self.memory = memory
        self.api_key = api_key or os.getenv("LLM_API_KEY") or os.getenv("ANTHROPIC_API_KEY", "")
        self.model = model
        self.min_exploitability = min_exploitability
        
        if get_llm_client:
            try:
                self.client = get_llm_client(self.api_key)
            except Exception as e:
                logger.warning(f"Failed to initialize LLM client: {e}")
                self.client = None
        else:
            self.client = None
    
    async def plan(
        self,
        scan_id: str,
        approved_findings: list[VulnHypothesis],
        loop_iteration: int = 1,
        retry_context: Optional[str] = None,
        emit: Optional[Callable] = None,
    ) -> Agent3Output:
        """
        Generate exploit plans for approved findings.
        
        Args:
            scan_id: Current scan ID
            approved_findings: Hypotheses approved for exploitation
            loop_iteration: Current iteration in Agent4→Agent3 loop
            retry_context: Context from Agent 4 if this is a retry
        """
        logger.info(
            "Agent 3: Planning (loop %d, %d findings, retry=%s)",
            loop_iteration, len(approved_findings), bool(retry_context),
        )
        
        # Get memory state
        family_stats = self.memory.get_family_stats(scan_id)
        infra_indicators = self.memory.get_infra_indicators(scan_id)
        
        plans: list[ExploitPlan] = []
        skipped: list[dict[str, str]] = []
        
        for hypothesis in approved_findings:
            # ── Confidence gate ───────────────────────────────
            if hypothesis.confidence.exploitability_confidence < self.min_exploitability:
                skipped.append({
                    "hypothesis_id": hypothesis.hypothesis_id,
                    "family": self._infer_family(hypothesis),
                    "reason": (
                        f"exploitability_confidence "
                        f"({hypothesis.confidence.exploitability_confidence:.2f}) "
                        f"below threshold ({self.min_exploitability})"
                    ),
                    "action": "gather_more_context",
                })
                continue
            
            # ── Score strategy ────────────────────────────────
            family = self._infer_family(hypothesis)
            score = self._score_strategy(
                hypothesis, family, family_stats
            )
            
            # ── Adaptive exploit rule ─────────────────────────
            exploit_confidence = hypothesis.confidence.exploitability_confidence
            is_probe_only = 0.4 <= exploit_confidence < 0.6
            
            if score <= 0.05:
                skipped.append({
                    "hypothesis_id": hypothesis.hypothesis_id,
                    "family": family,
                    "reason": f"Score too low after memory penalty ({score:.3f})",
                })
                continue
            
            # ── Generate plan ─────────────────────────────────
            plan = await self._generate_plan(
                hypothesis, family, score, loop_iteration,
                retry_context, infra_indicators,
                is_probe_only=is_probe_only,
                emit=emit,
            )
            plans.append(plan)
        
        # Sort plans by priority (highest first)
        plans.sort(key=lambda p: p.priority_score, reverse=True)
        
        output = Agent3Output(
            scan_id=scan_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            plans=plans,
            skipped_families=skipped,
            loop_iteration=loop_iteration,
            memory_summary={
                "family_stats": family_stats,
                "infra_indicators": infra_indicators[:10],
                "total_prior_attempts": sum(
                    s.get("total", 0) for s in family_stats.values()
                ),
            },
        )
        
        logger.info(
            "Agent 3 complete: %d plans, %d skipped",
            len(plans), len(skipped),
        )
        
        return output
    
    # ─────────────────────────────────────────────────────────
    # Scoring
    # ─────────────────────────────────────────────────────────
    
    def _score_strategy(
        self,
        hypothesis: VulnHypothesis,
        family: str,
        family_stats: dict[str, dict],
    ) -> float:
        """
        Memory-weighted priority scoring.
        
        Penalizes entire attack families that have failed multiple times,
        with different weights for infra-blocked vs genuine non-vulns.
        """
        base_score = hypothesis.confidence.exploitability_confidence
        
        stats = family_stats.get(family, {})
        family_failures = stats.get("failures", 0)
        failure_classes = stats.get("failure_classes", {})
        
        infra_blocks = failure_classes.get("infra_blocked", 0)
        not_vuln = failure_classes.get("not_vulnerable", 0)
        
        # Penalize repeated family failures
        family_penalty = min(0.4, family_failures * 0.15)
        
        # Distinguish infra blocks — lower penalty (infra might change)
        infra_penalty = min(0.2, infra_blocks * 0.05)
        
        # Extra penalty for confirmed not-vulnerable
        not_vuln_penalty = min(0.3, not_vuln * 0.15)
        
        # Past successes in family reduce penalty
        successes = stats.get("successes", 0)
        success_bonus = min(0.2, successes * 0.1)
        
        score = base_score - family_penalty - infra_penalty - not_vuln_penalty + success_bonus
        
        logger.debug(
            "Score for %s/%s: base=%.2f, fam_pen=%.2f, infra_pen=%.2f, "
            "nv_pen=%.2f, bonus=%.2f → final=%.3f",
            hypothesis.hypothesis_id, family, base_score,
            family_penalty, infra_penalty, not_vuln_penalty,
            success_bonus, score,
        )
        
        return max(0.0, min(1.0, score))
    
    # ─────────────────────────────────────────────────────────
    # Plan Generation
    # ─────────────────────────────────────────────────────────
    
    async def _generate_plan(
        self,
        hypothesis: VulnHypothesis,
        family: str,
        score: float,
        loop_iteration: int,
        retry_context: Optional[str],
        infra_indicators: list[str],
        is_probe_only: bool = False,
        emit: Optional[Callable] = None,
    ) -> ExploitPlan:
        """Generate an exploit plan, using LLM if available."""
        plan_id = f"plan-{uuid.uuid4().hex[:8]}"
        
        # Try LLM generation first
        if self.client and loop_iteration > 1 and retry_context:
            llm_plan = await self._llm_generate_plan(
                hypothesis, family, score, loop_iteration,
                retry_context, infra_indicators, emit=emit
            )
            if llm_plan:
                # If probe only, truncate to first 2 steps
                if is_probe_only:
                    llm_plan.steps = llm_plan.steps[:2]
                return llm_plan
        
        # Template-based fallback
        template = ATTACK_TEMPLATES.get(family, ATTACK_TEMPLATES.get("sqli", {}))
        
        steps = []
        full_steps = template.get("steps", [])
        # Confidence 0.4-0.6: only first 2 steps (targeted probe)
        if is_probe_only:
            full_steps = full_steps[:2]
            
        for i, step_tmpl in enumerate(full_steps, 1):
            method = step_tmpl.get("method", "GET")
            headers = step_tmpl.get("headers")
            params = step_tmpl.get("parameters")
            payload = step_tmpl.get("payload")
            
            step = ExploitStep(
                step_number=i,
                action=step_tmpl["action"],
                tool=step_tmpl.get("tool", "httpx"),
                target=hypothesis.attack_surface,
                method=method,
                headers=headers,
                parameters=params,
                payload=payload,
                expected_indicator=step_tmpl.get("expected", ""),
                fallback=f"Try variant payload for step {i}" if i > 1 else None,
            )
            step.poc_curl = self._generate_poc_curl(step)
            steps.append(step)
        
        # Adjust for infra indicators
        pivot_rationale = self._build_pivot_rationale(
            hypothesis, family, loop_iteration,
            retry_context, infra_indicators,
        )
        
        return ExploitPlan(
            plan_id=plan_id,
            hypothesis_id=hypothesis.hypothesis_id,
            attack_family=family,
            priority_score=score,
            steps=steps,
            preconditions=self._infer_preconditions(hypothesis, infra_indicators),
            pivot_rationale=pivot_rationale,
            estimated_noise_level=template.get("noise_level", "medium"),
            poc_curl="\n\n".join(s.poc_curl for s in steps if s.poc_curl)
        )

    def _generate_poc_curl(self, step: ExploitStep) -> Optional[str]:
        """Generate a human-readable curl command for an exploit step."""
        if step.tool != "httpx":
            return None
        
        parts = ["curl"]
        
        # Method
        if step.method != "GET":
            parts.append(f"-X {step.method}")
        
        # URL + Params
        url = step.target
        if step.parameters:
            from urllib.parse import urlencode
            query = urlencode(step.parameters)
            if "?" in url:
                url += f"&{query}"
            else:
                url += f"?{query}"
        parts.append(f"\"{url}\"")
        
        # Headers
        if step.headers:
            for k, v in step.headers.items():
                parts.append(f"-H \"{k}: {v}\"")
        
        # Body
        if step.payload:
            # Escape double quotes in payload
            safe_payload = step.payload.replace("\"", "\\\"")
            parts.append(f"-d \"{safe_payload}\"")
            
        return " ".join(parts)
    
    async def _llm_generate_plan(
        self,
        hypothesis: VulnHypothesis,
        family: str,
        score: float,
        loop_iteration: int,
        retry_context: str,
        infra_indicators: list[str],
        emit: Optional[Callable] = None,
    ) -> Optional[ExploitPlan]:
        """Use Claude to generate an adaptive exploit plan on retry loops."""
        prompt, _ = scrub_prompt_chunk(f"""Generate an exploit plan for this vulnerability hypothesis.
Reason step by step about previous failures and infrastructure controls.

## Hypothesis
- ID: {hypothesis.hypothesis_id}
- Description: {hypothesis.hypothesis}
- Attack Surface: {hypothesis.attack_surface}
- Severity: {hypothesis.severity.value}
- Exploitability: {hypothesis.confidence.exploitability_confidence}

## Retry Context (Loop {loop_iteration})
{retry_context}

## Knowledge of Infrastructure Controls
{chr(10).join(f'- {ind}' for ind in infra_indicators[:10]) or "None detected"}

## Attack Family: {family}

Generate a plan that addresses the failure in the retry context.
Explain why this pivot is better than alternatives.

Return the plan using the submit_exploit_plans tool.
For each step, ensure you provide:
- tool: 'httpx'
- target: the URL to attack (use the attack surface provided)
- method: GET, POST, PUT, etc.
- headers: a dict of HTTP headers
- parameters: a dict of URL query parameters
- payload: the literal body string (e.g. for SQLi probes)
- expected_indicator: what should be in the response to confirm success
""")
        
        try:
            tool = get_tool_for_agent("agent3_strategy_planner")
            response = await call_llm(
                model=self.model,
                max_tokens=2000,
                tools=[tool],
                tool_choice={"type": "function", "function": {"name": "submit_exploit_plans"}},
                messages=[{"role": "user", "content": prompt}],
            )

            # Emit raw LLM output
            raw_text = extract_raw_text(response)
            if emit:
                await emit("A3", "llm_raw_output", {
                    "message": "Agent 3 raw reasoning output",
                    "detail": raw_text,
                    "payload": {"raw": raw_text}
                })
            
            raw_data = extract_tool_call(response)
            if raw_data:
                # Use first plan if multiple returned, or handle single plan
                if "plans" in raw_data and raw_data["plans"]:
                    raw = raw_data["plans"][0]
                else:
                    raw = raw_data
                
                steps = []
                for s in raw.get("steps", []):
                    steps.append(ExploitStep(
                        step_number=s.get("step_number", len(steps) + 1),
                        action=s.get("action", ""),
                        tool=s.get("tool", "httpx"),
                        target=s.get("target", hypothesis.attack_surface),
                        method=s.get("method", "GET"),
                        headers=s.get("headers"),
                        parameters=s.get("parameters"),
                        payload=s.get("payload"),
                        expected_indicator=s.get("expected_indicator", ""),
                        fallback=s.get("fallback"),
                    ))
                    steps[-1].poc_curl = self._generate_poc_curl(steps[-1])
                    
                    return ExploitPlan(
                        plan_id=f"plan-{uuid.uuid4().hex[:8]}",
                        hypothesis_id=hypothesis.hypothesis_id,
                        attack_family=family,
                        priority_score=score,
                        steps=steps,
                        preconditions=raw.get("preconditions", []),
                        pivot_rationale=raw.get("pivot_rationale", raw.get("reasoning", "LLM-generated adaptive plan")),
                        estimated_noise_level=raw.get("estimated_noise_level", "medium"),
                        poc_curl="\n\n".join(s.poc_curl for s in steps if s.poc_curl)
                    )
        except Exception as e:
            logger.warning("LLM plan generation failed: %s", e)
        
        return None
    
    # ─────────────────────────────────────────────────────────
    # Helpers
    # ─────────────────────────────────────────────────────────
    
    def _infer_family(self, hypothesis: VulnHypothesis) -> str:
        """Infer attack family from hypothesis metadata."""
        text = (
            hypothesis.hypothesis.lower() + " " +
            hypothesis.reason.lower() + " " +
            " ".join(hypothesis.static_findings).lower()
        )
        
        family_keywords = {
            "sqli": ["sql injection", "sqli", "sql", "query", "CWE-89"],
            "xss": ["xss", "cross-site scripting", "script", "CWE-79"],
            "rce": ["command injection", "code execution", "rce", "eval", "exec", "CWE-78", "CWE-94"],
            "path_traversal": ["path traversal", "directory traversal", "lfi", "CWE-22"],
            "ssrf": ["ssrf", "server-side request", "CWE-918"],
            "auth_bypass": ["authentication", "authorization", "auth bypass", "idor", "CWE-287"],
            "insecure_deserialization": ["deserialization", "pickle", "marshal", "CWE-502"],
        }
        
        for family, keywords in family_keywords.items():
            if any(kw.lower() in text for kw in keywords):
                return family
        
        return "unknown"
    
    def _build_pivot_rationale(
        self,
        hypothesis: VulnHypothesis,
        family: str,
        loop_iteration: int,
        retry_context: Optional[str],
        infra_indicators: list[str],
    ) -> str:
        """Build a pivot rationale explaining strategy selection."""
        if loop_iteration == 1:
            return (
                f"Initial plan for {family} against {hypothesis.attack_surface}. "
                f"Exploitability confidence: {hypothesis.confidence.exploitability_confidence:.2f}."
            )
        
        parts = [f"Loop {loop_iteration} pivot for {family}."]
        
        if retry_context:
            parts.append(f"Previous failure context: {retry_context[:200]}")
        
        if infra_indicators:
            parts.append(
                f"Known infra controls: {', '.join(infra_indicators[:5])}"
            )
        
        return " ".join(parts)
    
    def _infer_preconditions(
        self,
        hypothesis: VulnHypothesis,
        infra_indicators: list[str],
    ) -> list[str]:
        """Infer preconditions for an exploit plan."""
        preconditions = ["Target sandbox is running"]
        
        # Check for auth requirements
        for ind in infra_indicators:
            if "auth" in ind.lower() or "401" in ind:
                preconditions.append("Valid authentication credentials")
            if "rate" in ind.lower() or "429" in ind:
                preconditions.append("Rate limiting may need to be handled")
            if "waf" in ind.lower():
                preconditions.append("WAF evasion may be required")
        
        return preconditions
