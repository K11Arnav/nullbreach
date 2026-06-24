"""
agents/agent2_vuln_analyst.py — Session 8: Vulnerability Analyst + Interactive Triage

Two modes, called sequentially:
  Mode 1 — Analysis: Runs Semgrep + Bandit sync, merges CodeQL when available,
           cross-references CVEs, outputs ranked findings with dual confidence.
  Mode 2 — Re-evaluation: Takes a finding + user context, re-evaluates with
           explicit instruction to maintain independent judgment.

Triage flow:
  1. Surface ranked findings via CLI table
  2. User picks: approve / dismiss / provide context
  3. Context-provided → Mode 2 re-evaluation
  4. Only approved findings proceed to Agent 3
"""

from __future__ import annotations

import sys
from pathlib import Path
# Fix sys.path to allow standalone execution
sys.path.append(str(Path(__file__).resolve().parent.parent.parent))


import asyncio
import json
import logging
import os
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Optional, Callable

try:
    from backend.services.llm_client import get_llm_client
except ImportError:
    get_llm_client = None

from backend.services.preflight.secret_scrubber import scrub_prompt_chunk
from backend.models.agent_outputs import (
    Agent1Output,
    Agent2Output,
    ConfidenceScore,
    DataFlowNode,
    Severity,
    StaticFinding,
    TriageDecision,
    TriageItem,
    VulnHypothesis,
    get_tool_for_agent,
)
from backend.services.tools.dynamic_probes.cerebras_client import call_llm, extract_tool_call, extract_raw_text
from backend.services.tools.semgrep_runner import run_semgrep
from backend.services.tools.bandit_runner import run_bandit
from backend.agents.confidence import calculate_static_confidence, build_confidence_prompt_context, SinkType

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────
# Mode 2 Re-evaluation System Prompt
# ─────────────────────────────────────────────────────────────

MODE2_SYSTEM_PROMPT = """You are a security vulnerability analyst performing an independent re-evaluation.

The user has provided context arguing this vulnerability may be acceptable or represents
a deliberate tradeoff. Evaluate this context against the following criteria:
1. Does the context describe a real technical control that limits exploitability?
2. Is the control enforced at the infrastructure level or could it be bypassed?
3. Is the severity high enough that the vulnerability should be fixed regardless?

You are required to disagree with the user if the risk is critical or high severity
and the proposed control is not technically sufficient. Do not defer to the user's
preference — your job is to give an accurate risk assessment.

You MUST use the provided tool to submit your assessment. Do not respond in plain text."""

MODE2_TOOL = {
    "name": "submit_reevaluation",
    "description": "Submit the re-evaluation assessment of a vulnerability finding",
    "input_schema": {
        "type": "object",
        "properties": {
            "updated_exploitability_confidence": {
                "type": "number",
                "minimum": 0.0,
                "maximum": 1.0,
                "description": "Updated exploitability confidence after considering user context",
            },
            "assessment": {
                "type": "string",
                "description": "Detailed technical assessment of whether the user's context is sufficient",
            },
            "recommendation": {
                "type": "string",
                "enum": ["dismiss", "downgrade", "uphold"],
                "description": "dismiss=context sufficient, downgrade=lower priority, uphold=fix regardless",
            },
            "overridden_by_user": {
                "type": "boolean",
                "description": "Always false — the model never defers to user preference over security",
            },
        },
        "required": [
            "updated_exploitability_confidence",
            "assessment",
            "recommendation",
            "overridden_by_user",
        ],
    },
}


class Agent2VulnAnalyst:
    """
    Agent 2: Vulnerability Analyst + Interactive Triage.
    
    Mode 1: Static analysis → hypothesis generation → triage manifest
    Mode 2: Per-finding re-evaluation with user context
    """
    
    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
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
    
    # ─────────────────────────────────────────────────────────
    # Mode 1: Analysis
    # ─────────────────────────────────────────────────────────
    
    async def analyze(
        self,
        scan_id: str,
        agent1_output: Agent1Output,
        repo_path: str,
        codeql_findings: Optional[list] = None,
        repo_summary: Optional[Any] = None,
        emit: Optional[Callable] = None,
    ) -> Agent2Output:
        """
        Mode 1: Run static analysis tools, cross-reference CVEs,
        generate ranked vulnerability hypotheses.
        """
        start_time = time.monotonic()
        logger.info("Agent 2 Mode 1: Starting vulnerability analysis")
        
        # ── Run static analysis tools ─────────────────────────
        all_findings: list[StaticFinding] = []
        
        # Semgrep (fast, rule-based)
        semgrep_findings = run_semgrep(repo_path)
        for f in semgrep_findings:
            all_findings.append(StaticFinding(
                tool="semgrep",
                rule_id=f.rule_id,
                file=f.file,
                line=f.line,
                message=f.message,
                severity=f.severity,
                snippet=f.snippet,
                cwe=f.cwe,
            ))
        
        # Bandit (Python-specific)
        bandit_findings = run_bandit(repo_path)
        for f in bandit_findings:
            all_findings.append(StaticFinding(
                tool="bandit",
                rule_id=f.test_id,
                file=f.file,
                line=f.line,
                message=f.issue_text,
                severity=f.severity,
                snippet=f.snippet,
                cwe=f.cwe,
            ))
        
        # CodeQL (merge if available)
        codeql_pending = True
        if codeql_findings is not None:
            codeql_pending = False
            for f in codeql_findings:
                all_findings.append(StaticFinding(
                    tool="codeql",
                    rule_id=f.query_id,
                    file=f.file,
                    line=f.line,
                    message=f.message,
                    severity=f.severity,
                    snippet="",
                    cwe=f.cwe,
                ))
        
        logger.info(
            "Static analysis: %d findings (%d semgrep, %d bandit, %s codeql)",
            len(all_findings), len(semgrep_findings), len(bandit_findings),
            len(codeql_findings) if codeql_findings else "pending",
        )
        
        # ── Generate hypotheses via LLM ───────────────────────
        hypotheses = await self._generate_hypotheses(
            all_findings, agent1_output, repo_path, repo_summary=repo_summary, emit=emit
        )
        
        # ── Cross-reference: findings in multiple tools get higher confidence ──
        self._cross_reference_confidence(hypotheses, all_findings)
        
        # ── Build triage manifest ─────────────────────────────
        triage_manifest = self._build_triage_manifest(hypotheses)
        
        duration = time.monotonic() - start_time
        
        output = Agent2Output(
            scan_id=scan_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            static_findings=all_findings,
            hypotheses=hypotheses,
            triage_manifest=triage_manifest,
            codeql_pending=codeql_pending,
            total_files_analyzed=len(agent1_output.file_manifest),
            analysis_duration_seconds=round(duration, 2),
        )
        
        logger.info(
            "Agent 2 Mode 1 complete: %d findings, %d hypotheses, %.1fs",
            len(all_findings), len(hypotheses), duration,
        )
        
        return output
    
    # ─────────────────────────────────────────────────────────
    # Mode 2: Re-evaluation
    # ─────────────────────────────────────────────────────────
    
    def reevaluate(
        self,
        hypothesis: VulnHypothesis,
        user_context: str,
    ) -> dict[str, Any]:
        """
        Mode 2: Re-evaluate a finding with user-provided context.
        
        The system prompt explicitly instructs the model to maintain
        independent judgment and disagree if warranted.
        
        Returns:
            {
                "updated_exploitability_confidence": float,
                "assessment": str,
                "recommendation": "dismiss" | "downgrade" | "uphold",
                "overridden_by_user": False  # always
            }
        """
        if not self.client:
            logger.warning("No LLM client — returning conservative default")
            return {
                "updated_exploitability_confidence": hypothesis.confidence.exploitability_confidence,
                "assessment": "Unable to re-evaluate without LLM — maintaining original assessment",
                "recommendation": "uphold",
                "overridden_by_user": False,
            }
        
        # Build the finding context
        finding_desc, _ = scrub_prompt_chunk(f"""## Vulnerability Finding
- ID: {hypothesis.hypothesis_id}
- Hypothesis: {hypothesis.hypothesis}
- Severity: {hypothesis.severity.value}
- Attack Surface: {hypothesis.attack_surface}
- Static Confidence: {hypothesis.confidence.static_confidence}
- Exploitability Confidence: {hypothesis.confidence.exploitability_confidence}
- Reason: {hypothesis.reason}
- Why NOT vulnerable: {hypothesis.why_not_vulnerable}
- Exploitability Notes: {hypothesis.exploitability_notes}

## User-Provided Context
{user_context or "None"}
""")
        
        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=1500,
                system=MODE2_SYSTEM_PROMPT,
                tools=[MODE2_TOOL],
                tool_choice={"type": "tool", "name": "submit_reevaluation"},
                messages=[{"role": "user", "content": finding_desc}],
            )
            
            # Extract tool call result
            for block in response.content:
                if block.type == "tool_use" and block.name == "submit_reevaluation":
                    result = block.input
                    # Force overridden_by_user to False
                    result["overridden_by_user"] = False
                    return result
            
            logger.warning("LLM did not return tool call for re-evaluation")
            return {
                "updated_exploitability_confidence": hypothesis.confidence.exploitability_confidence,
                "assessment": "Model did not produce structured output",
                "recommendation": "uphold",
                "overridden_by_user": False,
            }
        
        except Exception as e:
            logger.error("Re-evaluation failed: %s", e)
            return {
                "updated_exploitability_confidence": hypothesis.confidence.exploitability_confidence,
                "assessment": f"Re-evaluation error: {str(e)[:100]}",
                "recommendation": "uphold",
                "overridden_by_user": False,
            }
    
    # ─────────────────────────────────────────────────────────
    # Hypothesis Generation
    # ─────────────────────────────────────────────────────────
    async def _generate_hypotheses(
        self,
        static_findings: list[StaticFinding],
        agent1_output: Agent1Output,
        repo_path: str,
        repo_summary: Optional[Any] = None,
        emit: Optional[Callable] = None,
    ) -> list[VulnHypothesis]:
        """
        Generate vulnerability hypotheses from static findings + context.
        Uses LLM to reason about findings if available, otherwise
        uses rule-based fallback.
        """
        if self.client and static_findings:
            return await self._llm_generate_hypotheses(
                static_findings, agent1_output, repo_path, repo_summary=repo_summary, emit=emit
            )
        
        return self._rule_based_hypotheses(static_findings, agent1_output)
    
    async def _llm_generate_hypotheses(
        self,
        findings: list[StaticFinding],
        agent1_output: Agent1Output,
        repo_path: str,
        repo_summary: Optional[Any] = None,
        emit: Optional[Callable] = None,
    ) -> list[VulnHypothesis]:
        """Use Claude to generate reasoned hypotheses."""
        # Build findings summary
        findings_text = "\n".join(
            f"- [{f.tool}:{f.rule_id}] {f.severity.value} | {f.file}:{f.line} | {f.message[:100]}"
            + (f" | CWE: {f.cwe}" if f.cwe else "")
            for f in findings[:40]  # Cap to prevent token overflow
        )
        
        # CVE context
        cve_text = "\n".join(
            f"- {c.cve_id} ({c.severity.value}, CVSS {c.cvss_score}) → {c.affected_component}"
            for c in agent1_output.cve_matches[:15]
        )
        
        # AST insights
        ast_text = "\n".join(
            f"- [{i.pattern}] {i.file}:{i.line_range[0]} → {i.risk_indicator[:60]}"
            for i in agent1_output.ast_insights[:20]
        )
        
        prompt, _ = scrub_prompt_chunk(f"""You are a senior security vulnerability analyst. Before outputting findings, reason step by step:
1. What does the taint trace show — where does untrusted input enter and where does it land?
2. Does the threat intel pattern match this specific code path, or just the framework generally?
3. What controls exist between the entry point and the sink?
4. Why is this path exploitable — AND why might it NOT be exploitable?
Populate the why_not_vulnerable field honestly. A finding with no plausible non-vulnerable explanation is likely a false positive.

## Static Analysis Findings
{findings_text or "No findings from static tools"}

## AST/Pattern Insights
{ast_text or "None"}

## Known CVEs for this Stack
{cve_text or "None"}

## Entry Points
{chr(10).join(f'- {ep}' for ep in agent1_output.entry_points[:15]) or "None"}

Output via submit_vulnerability_analysis tool only.
""")

        system_prompt = self._build_agent2_system_prompt(repo_summary)
        
        try:
            tool = get_tool_for_agent("agent2_vuln_analyst")
            response = await call_llm(
                model=self.model,
                max_tokens=4096,
                system=system_prompt,
                tools=[tool],
                tool_choice={"type": "function", "function": {"name": "submit_vulnerability_analysis"}},
                messages=[{"role": "user", "content": prompt}],
            )

            # Emit raw LLM output
            raw_text = extract_raw_text(response)
            if emit:
                await emit("A2", "llm_raw_output", {
                    "message": "Agent 2 raw reasoning output",
                    "detail": raw_text,
                    "payload": {"raw": raw_text}
                })
            
            raw_data = extract_tool_call(response)
            if raw_data:
                # Handle both single object or list wrapped in object
                if "hypotheses" in raw_data:
                    raw_hypotheses = raw_data["hypotheses"]
                else:
                    raw_hypotheses = [raw_data]
                    
                    return [
                        self._parse_hypothesis(h, i, findings)
                        for i, h in enumerate(raw_hypotheses)
                    ]
        except Exception as e:
            logger.warning("LLM hypothesis generation failed: %s", e)
        
        # Fallback to rule-based
        return self._rule_based_hypotheses(findings, agent1_output)
    
    def _rule_based_hypotheses(
        self,
        findings: list[StaticFinding],
        agent1_output: Agent1Output,
    ) -> list[VulnHypothesis]:
        """Generate hypotheses from findings without LLM (fallback)."""
        hypotheses: list[VulnHypothesis] = []
        
        # Group findings by file+line proximity for dedup
        seen: set[str] = set()
        
        for finding in findings:
            key = f"{finding.file}:{finding.line}:{finding.rule_id}"
            if key in seen:
                continue
            seen.add(key)
            
            # Determine exploitability from context
            exploit_conf = self._estimate_exploitability(
                finding, agent1_output
            )
            
            file_basename = finding.file.split("/")[-1]
            from backend.agents.agent1_context_intel import resolve_path_to_route
            attack_surface = resolve_path_to_route(finding.file, agent1_output.routes)
            if attack_surface == "/":
                # Fallback to file:line if no route matched
                attack_surface = f"{finding.file}:{finding.line}"

            hypotheses.append(VulnHypothesis(
                hypothesis_id=f"hyp-{uuid.uuid4().hex[:8]}",
                hypothesis=f"Potential {finding.message} vulnerability in {file_basename}",
                reason=(
                    f"Static analysis tool {finding.tool} flagged rule '{finding.rule_id}' "
                    f"on line {finding.line}. This pattern often indicates a security weakness "
                    f"where user-controlled data or system configuration is handled insecurely."
                ),
                attack_surface=attack_surface,
                confidence=ConfidenceScore(
                    static_confidence=self._severity_to_static_conf(finding.severity),
                    exploitability_confidence=exploit_conf,
                ),
                data_flow_trace=[],
                why_not_vulnerable=(
                    "This could be a false positive if the flagged data is not actually "
                    "user-controllable, or if there are upstream validation filters that "
                    "the static analysis tool failed to track. Manual verification is required."
                ),
                severity=finding.severity,
                exploitability_notes=(
                    f"The finding is located in {finding.file}. "
                    f"CWE Classification: {finding.cwe or 'Unclassified'}. "
                    f"To exploit this, an attacker would likely need to find a path from "
                    f"a network-facing endpoint to this specific execution point."
                ),
                related_cves=[
                    c.cve_id for c in agent1_output.cve_matches
                    if file_basename.split(".")[0].lower() in c.description.lower()
                ][:3],
                static_findings=[finding.rule_id],
            ))
        
        # Heuristic: Check for AI risks
        has_ai = any(item.name in {"openai", "langchain", "anthropic"} for item in agent1_output.tech_stack)
        if has_ai:
             # Look for findings related to prompt injection
             if any(f.rule_id == "prompt_injection" for f in findings):
                 hypotheses.append(VulnHypothesis(
                    hypothesis_id=f"hyp-ai-{uuid.uuid4().hex[:8]}",
                    hypothesis="Prompt Injection — Unfiltered User Input in LLM Call",
                    reason="Detected string concatenation or template interpolation before an LLM invocation.",
                    attack_surface="AI Chat/Prompt Interface",
                    confidence=ConfidenceScore(static_confidence=0.7, exploitability_confidence=0.6),
                    data_flow_trace=[],
                    why_not_vulnerable="Only safe if strict Pydantic OutputParsers or System Prompt boundaries are enforced.",
                    severity=Severity.HIGH,
                    exploitability_notes="An attacker could use social engineering or boundary escapes (e.g. 'Ignore previous instructions') to hijack the AI.",
                    related_cves=[],
                    static_findings=["heuristic-ai-prompt"],
                 ))

        # Heuristic: Generic SSRF/Path Traversal boost
        for finding in findings:
            if finding.rule_id in {"ssrf", "path_traversal"}:
                hypotheses.append(VulnHypothesis(
                    hypothesis_id=f"hyp-gen-{uuid.uuid4().hex[:8]}",
                    hypothesis=f"High-Risk {finding.rule_id.upper()} in {finding.file}",
                    reason=f"Detected unsafe {finding.rule_id} pattern with dynamic input.",
                    attack_surface=finding.file,
                    confidence=ConfidenceScore(static_confidence=0.85, exploitability_confidence=0.7),
                    data_flow_trace=[],
                    why_not_vulnerable="Safe if using an allowlist or strict validation (e.g. `pathlib.Path.resolve()`)",
                    severity=finding.severity,
                    exploitability_notes="This is a classic 'inefficiency' that allows attackers to read internal files or scan internal networks.",
                    related_cves=[],
                    static_findings=[finding.rule_id],
                ))

        # Heuristic: Check for missing rate limiting in web projects
        web_frameworks = {"express", "fastapi", "flask", "django"}
        rate_limiters = {"express-rate-limit", "slowapi", "flask-limiter", "django-ratelimit"}
        
        has_framework = any(item.name in web_frameworks for item in agent1_output.tech_stack)
        has_limiter = any(item.name in rate_limiters for item in agent1_output.tech_stack)
        
        if has_framework and not has_limiter:
            hypotheses.append(VulnHypothesis(
                hypothesis_id=f"hyp-res-{uuid.uuid4().hex[:8]}",
                hypothesis="Missing Rate Limiting / Denial of Service (DoS) vulnerability",
                reason=(
                    "The project identifies as a web application but no known rate-limiting "
                    "middleware was detected in the dependency stack or code imports."
                ),
                attack_surface="Entire Public API Surface",
                confidence=ConfidenceScore(static_confidence=0.8, exploitability_confidence=0.5),
                data_flow_trace=[],
                why_not_vulnerable="Could be mitigated by an external WAF or load balancer (e.g., Cloudflare, Nginx), but lack of application-level defense is risky.",
                severity=Severity.MEDIUM,
                exploitability_notes="An attacker could overwhelm the application with requests, leading to resource exhaustion or server death.",
                related_cves=[],
                static_findings=["heuristic-missing-ratelimit"],
            ))

        return hypotheses
    
    def _parse_hypothesis(
        self,
        raw: dict,
        index: int,
        findings: list[StaticFinding],
    ) -> VulnHypothesis:
        """Parse a raw hypothesis dict from LLM output."""
        # Parse data flow trace
        trace = []
        for node in raw.get("data_flow_trace", []):
            if isinstance(node, dict):
                trace.append(DataFlowNode(
                    file=node.get("file", ""),
                    line=int(node.get("line", 0)),
                    expression=node.get("expression", ""),
                    node_type=node.get("node_type", "transform"),
                ))

        # NEW: Compute deterministic confidence
        breakdown = calculate_static_confidence(
            tools_involved=raw.get("static_findings", []),
            has_source=any(n.node_type == "source" for n in trace),
            has_sink=any(n.node_type == "sink" for n in trace),
            taint_steps=len(trace),
            sink_type=self._classify_sink(trace),
            mitigating_controls=self._detect_mitigations(raw.get("exploitability_notes", ""))
        )

        # Parse severity
        sev_raw = raw.get("severity", "medium").lower()
        severity_map = {
            "critical": Severity.CRITICAL, "high": Severity.HIGH,
            "medium": Severity.MEDIUM, "low": Severity.LOW,
            "info": Severity.INFO,
        }
        severity = severity_map.get(sev_raw, Severity.MEDIUM)
        
        return VulnHypothesis(
            hypothesis_id=f"hyp-{uuid.uuid4().hex[:8]}",
            hypothesis=raw.get("hypothesis", f"Hypothesis {index + 1}"),
            reason=raw.get("reason", "LLM analysis"),
            attack_surface=raw.get("attack_surface", ""),
            confidence=ConfidenceScore(
                static_confidence=breakdown.final_static_confidence,
                exploitability_confidence=max(0.0, min(1.0, float((raw.get("confidence") or {}).get("exploitability_confidence", 0.3)))),
            ),
            data_flow_trace=trace,
            why_not_vulnerable=raw.get("why_not_vulnerable", "No mitigation identified"),
            severity=severity,
            exploitability_notes=f"{raw.get('exploitability_notes', '')}\n\n{build_confidence_prompt_context(breakdown)}",
            related_cves=raw.get("related_cves", []),
            static_findings=raw.get("static_findings", []),
        )
    
    # ─────────────────────────────────────────────────────────
    # Cross-Reference Confidence Boost
    # ─────────────────────────────────────────────────────────
    
    def _cross_reference_confidence(
        self,
        hypotheses: list[VulnHypothesis],
        findings: list[StaticFinding],
    ) -> None:
        """
        Refines static_confidence using the required formula:
        (SeverityWeight * LogicConfidence * PatternMatchDepth) / (1 + FalsePositiveHistory)
        """
        # 1. Map findings to locations for cross-tool correlation
        loc_tools: dict[str, set[str]] = {}
        for f in findings:
            # Group by file + coarse line distance (5 lines)
            key = f"{f.file}:{f.line // 5}"
            if key not in loc_tools:
                loc_tools[key] = set()
            loc_tools[key].add(f.tool)

        # 2. Score Weights
        sev_weights = {
            Severity.CRITICAL: 1.0,
            Severity.HIGH: 0.8,
            Severity.MEDIUM: 0.5,
            Severity.LOW: 0.2,
            Severity.INFO: 0.1
        }

        for hyp in hypotheses:
            if not hyp.attack_surface:
                continue

            # Identify tools involved in this finding at this location
            finding_tools = set()
            for loc_key, tools in loc_tools.items():
                # Matching logic: attack_surface usually contains file:line
                if hyp.attack_surface in loc_key:
                    finding_tools.update(tools)
            
            # LogicConfidence: 0.9 (CodeQL), 0.7 (Semgrep), 0.6 (Bandit)
            logic_conf = 0.6
            if "codeql" in finding_tools:
                logic_conf = 0.9
            elif "semgrep" in finding_tools:
                logic_conf = 0.7
            
            # PatternMatchDepth: 1.0 if multiple tools, 0.8 if single tool
            match_depth = 1.0 if len(finding_tools) >= 2 else 0.8
            
            # SeverityWeight
            sev_weight = sev_weights.get(hyp.severity, 0.5)
            
            # FalsePositiveHistory (stubbed as 0 for now)
            fp_history = 0

            # CALCULATE FORMULA
            static_score = (sev_weight * logic_conf * match_depth) / (1 + fp_history)
            
            # Update the hypothesis confidence
            hyp.confidence.static_confidence = round(static_score, 2)
            
            logger.debug(
                "Metric confidence for %s: %.2f (tools: %s, sev_w: %.1f)",
                hyp.hypothesis_id, static_score, finding_tools, sev_weight
            )

    
    # ─────────────────────────────────────────────────────────
    # Triage Manifest
    # ─────────────────────────────────────────────────────────
    
    def _build_triage_manifest(
        self, hypotheses: list[VulnHypothesis]
    ) -> list[TriageItem]:
        """Build ranked triage manifest from hypotheses."""
        # Sort by: severity (desc), then exploitability_confidence (desc)
        severity_order = {
            Severity.CRITICAL: 0, Severity.HIGH: 1,
            Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4,
        }
        
        sorted_hyps = sorted(
            hypotheses,
            key=lambda h: (
                severity_order.get(h.severity, 4),
                -h.confidence.exploitability_confidence,
                -h.confidence.static_confidence,
            ),
        )
        
        manifest = []
        for hyp in sorted_hyps:
            # Determine recommended action
            if (
                hyp.severity in (Severity.CRITICAL, Severity.HIGH)
                and hyp.confidence.exploitability_confidence >= 0.5
            ):
                recommended = TriageDecision.EXPLOIT
            elif hyp.confidence.exploitability_confidence >= 0.3:
                recommended = TriageDecision.EXPLOIT
            elif hyp.severity in (Severity.CRITICAL, Severity.HIGH):
                recommended = TriageDecision.MANUAL_REVIEW
            else:
                recommended = TriageDecision.DEFER
            
            manifest.append(TriageItem(
                hypothesis_id=hyp.hypothesis_id,
                severity=hyp.severity,
                confidence=hyp.confidence,
                summary=f"{hyp.hypothesis} — {hyp.attack_surface}",
                recommended_action=recommended,
            ))
        
        return manifest
    
    # ─────────────────────────────────────────────────────────
    # Helpers
    # ─────────────────────────────────────────────────────────
    
    @staticmethod
    def _severity_to_static_conf(severity: Severity) -> float:
        """Map severity to baseline static confidence."""
        return {
            Severity.CRITICAL: 0.85,
            Severity.HIGH: 0.75,
            Severity.MEDIUM: 0.6,
            Severity.LOW: 0.4,
            Severity.INFO: 0.2,
        }.get(severity, 0.5)
    
    @staticmethod
    def _estimate_exploitability(
        finding: StaticFinding,
        agent1_output: Agent1Output,
    ) -> float:
        """Estimate exploitability from finding + context."""
        base = 0.3
        
        # Higher if the file contains an entry point
        file_basename = finding.file.split("/")[-1]
        for ep in agent1_output.entry_points:
            if file_basename.replace(".py", "").replace(".js", "") in ep:
                base += 0.2
                break
        
        # Higher for certain CWEs
        high_exploit_cwes = {
            "CWE-89", "CWE-79", "CWE-78", "CWE-22", "CWE-502",
            "CWE-94", "CWE-918", "CWE-287", "CWE-306",
        }
        if finding.cwe and finding.cwe in high_exploit_cwes:
            base += 0.15
        
        # Higher severity → higher exploitability estimate
        sev_boost = {
            Severity.CRITICAL: 0.2, Severity.HIGH: 0.1,
            Severity.MEDIUM: 0.0, Severity.LOW: -0.1,
        }
        base += sev_boost.get(finding.severity, 0.0)
        
        return max(0.0, min(1.0, base))

    def _build_agent2_system_prompt(self, repo_summary: Optional[Any]) -> str:
        """
        Build a context-aware system prompt for Agent 2.
        """
        base_prompt = (
            "You are a senior security vulnerability analyst. "
            "Your task is to analyze static findings and generate exploitability hypotheses."
        )
        
        if not repo_summary:
            return base_prompt
            
        # Handle both dict or Pydantic model
        if hasattr(repo_summary, "model_dump"):
            data = repo_summary.model_dump()
        elif isinstance(repo_summary, dict):
            data = repo_summary
        else:
            data = {}

        # Grounding context
        grounding = (
            f"\n\nGROUNDING CONTEXT:\n"
            f"- System Type: {data.get('system_type', 'unknown')}\n"
            f"- Primary Purpose: {data.get('primary_purpose', 'unknown')}\n"
            f"- Data Sensitivity: {data.get('data_sensitivity', 'unknown')}\n"
            f"- Attack Surface Notes: {data.get('attack_surface_notes', 'unknown')}\n\n"
            "Use this context to prioritize findings. For example, a Low severity finding "
            "in a business-critical flow might be more important than a High severity "
            "finding in a debug script."
        )
        
        return base_prompt + grounding

    def _classify_sink(self, trace: list[DataFlowNode]) -> SinkType:
        """Classify the sink type based on the expression in the last node."""
        if not trace:
            return SinkType.UNKNOWN
            
        sink_node = next((n for n in reversed(trace) if n.node_type == "sink"), None)
        if not sink_node:
            return SinkType.UNKNOWN
            
        expr = sink_node.expression.lower()
        executive_patterns = [
            "os.system", "subprocess", "eval(", "exec(", "execute(", 
            "popen", "system(", "run_command", "sql", "query"
        ]
        
        if any(p in expr for p in executive_patterns):
            return SinkType.EXECUTIVE
            
        passive_patterns = ["log", "print", "render", "template", "echo"]
        if any(p in expr for p in passive_patterns):
            return SinkType.PASSIVE
            
        return SinkType.UNKNOWN

    def _detect_mitigations(self, notes: str) -> list[str]:
        """Detect mitigating controls mentioned in notes."""
        controls = []
        notes_lower = notes.lower()
        
        mitigation_map = {
            "auth": ["authenticated", "login required", "admin only", "jwt"],
            "validation": ["regex", "validate", "filter", "whitelist", "allowlist"],
            "waf": ["waf", "cloudflare", "firewall"],
            "sandbox": ["sandbox", "isolated", "container"]
        }
        
        for name, keywords in mitigation_map.items():
            if any(k in notes_lower for k in keywords):
                controls.append(name)
                
        return controls
