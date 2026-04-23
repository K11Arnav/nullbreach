"""
graph/pipeline.py — Session 14+16: LangGraph Pipeline (Phase 3 + Hardening)

Smart loop exit: does NOT just hard-cutoff at max_loops.
When the best strategy score (after memory penalties) drops below 0.25,
the loop exits early and findings are marked "attempted, unconfirmed".

Checkpoint state saved after each agent completes so --resume works.

Streaming: Claude responses streamed in real time during agent execution.

Phase 4 hardening: every agent output passes through safe_agent_call
(Pydantic validation + range checks + payload sanitization).
Sandbox mode enforced at process start.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from datetime import datetime, timezone
from typing import Any, TypedDict, Optional, Callable, TypeVar, Type

from schemas.agent_outputs import (
    Agent1Output,
    Agent2Output,
    Agent3Output,
    Agent4Output,
    Agent5Output,
    Agent6Output,
    AttackResult,
    TriageDecision,
    VulnHypothesis,
)

logger = logging.getLogger(__name__)

# Strategy score threshold — below this, no viable strategies remain
STRATEGY_EXIT_THRESHOLD = 0.25


# ─────────────────────────────────────────────────────────────
# State Definition
# ─────────────────────────────────────────────────────────────

class PipelineState(TypedDict, total=False):
    """State shared across all agents in the pipeline."""
    # Input
    scan_id: str
    repo_path: str
    max_loops: int
    memory_backend: str

    # Agent outputs
    agent1_output: Optional[Agent1Output]
    agent2_output: Optional[Agent2Output]
    agent3_output: Optional[Agent3Output]
    agent4_output: Optional[Agent4Output]
    agent5_output: Optional[Agent5Output]
    agent6_output: Optional[Agent6Output]

    # Approved findings (post-triage)
    approved_findings: Optional[list[VulnHypothesis]]
    dismissed_findings: Optional[list[dict]]

    # Loop control
    current_loop: int
    should_retry: bool
    retry_context: Optional[str]
    best_strategy_score: float  # best priority_score from Agent3 plans
    loop_exit_reason: Optional[str]  # why the loop exited

    # Triage
    triage_approved: bool

    # Tracking
    secrets_redacted_count: int

    # Checkpoint
    checkpoint_enabled: bool

    # Delta baseline
    delta_baseline_scan_id: Optional[str]

    # Callbacks
    emit_fn: Optional[Callable[[str, str, dict], None]]

    # Error tracking
    errors: list[str]

    # Final
    completed: bool


def create_initial_state(
    scan_id: str,
    repo_path: str,
    max_loops: int = 5,
    memory_backend: str = "sqlite",
    checkpoint_enabled: bool = True,
    delta_baseline_scan_id: Optional[str] = None,
    emit_fn: Optional[Callable[[str, str, dict], None]] = None,
) -> PipelineState:
    """Create the initial pipeline state."""
    return PipelineState(
        scan_id=scan_id,
        repo_path=repo_path,
        max_loops=max_loops,
        memory_backend=memory_backend,
        agent1_output=None,
        agent2_output=None,
        agent3_output=None,
        agent4_output=None,
        agent5_output=None,
        agent6_output=None,
        approved_findings=None,
        dismissed_findings=None,
        current_loop=0,
        should_retry=False,
        retry_context=None,
        best_strategy_score=1.0,
        loop_exit_reason=None,
        triage_approved=False,
        secrets_redacted_count=0,
        checkpoint_enabled=checkpoint_enabled,
        delta_baseline_scan_id=delta_baseline_scan_id,
        emit_fn=emit_fn,
        errors=[],
        completed=False,
    )


# ─────────────────────────────────────────────────────────────
# Checkpoint helper
# ─────────────────────────────────────────────────────────────

def _checkpoint(state: PipelineState, node_name: str) -> None:
    """Save checkpoint after node completes (if enabled)."""
    if not state.get("checkpoint_enabled", True):
        return
    try:
        from graph.checkpoint import CheckpointManager
        cm = CheckpointManager(state["scan_id"])
        cm.save(node_name, dict(state))
    except Exception as e:
        logger.warning("Checkpoint save failed for %s: %s", node_name, e)


# ─────────────────────────────────────────────────────────────
# Streaming helper
# ─────────────────────────────────────────────────────────────

def _emit(msg: str, style: str = "dim") -> None:
    """Emit a real-time status message to the console."""
    try:
        from rich.console import Console
        console = Console(stderr=True)
        console.print(f"  [{style}]{msg}[/{style}]")
    except ImportError:
        print(f"  {msg}", file=sys.stderr)


def _signal(state: PipelineState, agent_code: str, message: str, detail: str = "", type: str = "info"):
    """Signal an event to both console and frontend."""
    if state.get("emit_fn"):
        state["emit_fn"](agent_code, type, {"message": message, "detail": detail})
    _emit(f"{agent_code}: {message}", "cyan" if type == "info" else "yellow")


# ─────────────────────────────────────────────────────────────
# Node Functions
# ─────────────────────────────────────────────────────────────

def run_preflight(state: PipelineState) -> PipelineState:
    """Pre-flight validation node — including sandbox enforcement."""
    from preflight.validator import validate_repo
    from preflight.secret_scrubber import scrub_directory, reset_redaction_log
    from schemas.agent_outputs import PreflightConfig
    from guardrails.sandbox_check import enforce_sandbox_mode

    # Hard check — process exits if NULLBREACH_SANDBOX is not set
    enforce_sandbox_mode()

    _signal(state, "PF", "Pre-flight: validating repository…")

    config = PreflightConfig(
        max_uncompressed_mb=int(os.getenv("MAX_UNCOMPRESSED_MB", "500")),
        max_tokens_per_file=int(os.getenv("MAX_TOKENS_PER_FILE", "8000")),
    )

    validation = validate_repo(state["repo_path"], config)
    if validation.resolved_path:
        state["repo_path"] = validation.resolved_path

    if not validation.safe:
        state["errors"] = state.get("errors", []) + ["Pre-flight validation failed"]
        raise RuntimeError("Pre-flight validation failed — aborting pipeline")

    # Secret scrubbing
    reset_redaction_log()
    scrub_result = scrub_directory(state["repo_path"], use_detect_secrets=True)
    state["secrets_redacted_count"] = scrub_result.get("total_redactions", 0)

    _emit(
        f"Pre-flight passed ✓ (secrets redacted: {state['secrets_redacted_count']})",
        "green",
    )
    _checkpoint(state, "preflight")
    return state


def run_agent1(state: PipelineState) -> PipelineState:
    """Agent 1: Context & Intel — AST + CVE enrichment."""
    from agents.agent1_context_intel import Agent1ContextIntel
    from guardrails.safe_call import safe_agent_call

    _signal(state, "agent1", "Scanning codebase structure + querying CVEs…")
    agent = Agent1ContextIntel()
    state["agent1_output"] = safe_agent_call(
        agent.run, Agent1Output, "agent1",
        state["scan_id"], state["repo_path"],
    )

    out = state["agent1_output"]
    _emit(
        f"Agent 1 ✓ — {len(out.tech_stack)} stack items, "
        f"{len(out.cve_matches)} CVEs, "
        f"{len(out.ast_insights)} patterns, "
        f"{len(out.entry_points)} entry points",
        "green",
    )
    _checkpoint(state, "agent1")
    return state


def run_agent2(state: PipelineState) -> PipelineState:
    """Agent 2: Vulnerability Analyst — analysis + triage."""
    from agents.agent2_vuln_analyst import Agent2VulnAnalyst
    from guardrails.safe_call import safe_agent_call

    _signal(state, "agent2", "Running static analysis + hypothesis generation…")
    agent = Agent2VulnAnalyst()
    state["agent2_output"] = safe_agent_call(
        agent.analyze, Agent2Output, "agent2",
        state["scan_id"],
        state["agent1_output"],
        state["repo_path"],
    )

    out = state["agent2_output"]
    
    # Emit findings to frontend
    if state.get("emit_fn"):
        for h in out.hypotheses:
            state["emit_fn"]("agent2", "finding", {
                "message": f"Hypothesis: {h.hypothesis[:100]}…",
                "detail": f"Severity: {h.severity.value.upper()} | {h.attack_surface}",
                "payload": h.model_dump()
            })

    _emit(
        f"Agent 2 ✓ — {len(out.hypotheses)} hypotheses from "
        f"{len(out.static_findings)} static findings "
        f"({out.analysis_duration_seconds:.1f}s)",
        "green",
    )
    _checkpoint(state, "agent2")
    return state


def run_triage_gate(state: PipelineState) -> PipelineState:
    """Human triage approval gate."""
    from gate.human_approval import HumanApprovalGate
    from agents.agent2_vuln_analyst import Agent2VulnAnalyst

    _emit("Triage gate: awaiting human decisions…", "yellow bold")

    auto_approve = os.getenv("AUTO_APPROVE", "false").lower() in ("true", "1", "yes")
    gate = HumanApprovalGate(auto_approve=auto_approve)
    agent2 = Agent2VulnAnalyst()

    # Surface triage
    triage_items = gate.approve_triage(state["agent2_output"].triage_manifest)

    # Process decisions
    approved: list[VulnHypothesis] = []
    dismissed: list[dict] = []

    hyp_map = {h.hypothesis_id: h for h in state["agent2_output"].hypotheses}

    for item in triage_items:
        hyp = hyp_map.get(item.hypothesis_id)
        if not hyp:
            continue

        if item.user_decision == TriageDecision.EXPLOIT:
            approved.append(hyp)

        elif item.user_decision == TriageDecision.SKIP:
            dismissed.append({
                "hypothesis_id": item.hypothesis_id,
                "severity": item.severity.value,
                "static_confidence": item.confidence.static_confidence,
                "exploitability_confidence": item.confidence.exploitability_confidence,
                "user_notes": item.user_notes or "No context provided",
                "reevaluation_recommendation": "dismissed",
            })

        elif item.user_decision == TriageDecision.MANUAL_REVIEW:
            if item.user_notes:
                result = agent2.reevaluate(hyp, item.user_notes)
                if result["recommendation"] == "dismiss":
                    dismissed.append({
                        "hypothesis_id": item.hypothesis_id,
                        "severity": item.severity.value,
                        "static_confidence": item.confidence.static_confidence,
                        "exploitability_confidence": result["updated_exploitability_confidence"],
                        "user_notes": item.user_notes,
                        "reevaluation_recommendation": "dismissed",
                        "assessment": result["assessment"],
                    })
                else:
                    approved.append(hyp)
            else:
                approved.append(hyp)

    state["approved_findings"] = approved
    state["dismissed_findings"] = dismissed
    state["triage_approved"] = len(approved) > 0

    _emit(
        f"Triage ✓ — {len(approved)} approved, {len(dismissed)} dismissed",
        "green",
    )
    _checkpoint(state, "triage_gate")
    return state


def run_agent3(state: PipelineState) -> PipelineState:
    """Agent 3: Strategy Planner — exploit planning with memory."""
    from agents.agent3_strategy_planner import Agent3StrategyPlanner
    from memory.attack_memory import create_memory_store
    from guardrails.safe_call import safe_agent_call

    loop = state.get("current_loop", 0)
    _signal(state, "A3", f"Agent 3: Planning exploit strategies (loop {loop + 1})…")

    memory = create_memory_store(state.get("memory_backend", "sqlite"))
    agent = Agent3StrategyPlanner(memory=memory)

    state["agent3_output"] = safe_agent_call(
        agent.plan, Agent3Output, "agent3",
        state["scan_id"],
        state.get("approved_findings", []),
        loop_iteration=loop + 1,
        retry_context=state.get("retry_context"),
    )

    # Track best available strategy score for smart exit
    plans = state["agent3_output"].plans
    if plans:
        state["best_strategy_score"] = max(p.priority_score for p in plans)
    else:
        state["best_strategy_score"] = 0.0

    _emit(
        f"Agent 3 ✓ — {len(plans)} plans, "
        f"best score: {state['best_strategy_score']:.2f}, "
        f"skipped: {len(state['agent3_output'].skipped_families)}",
        "green",
    )
    _checkpoint(state, "agent3")
    return state


def run_agent4(state: PipelineState) -> PipelineState:
    """Agent 4: Executor & Evaluator — fire payloads + reason."""
    from agents.agent4_executor_evaluator import Agent4ExecutorEvaluator
    from memory.attack_memory import create_memory_store
    from guardrails.safe_call import safe_agent_call

    _signal(state, "A4", "Agent 4: Executing exploit plans…")

    memory = create_memory_store(state.get("memory_backend", "sqlite"))
    agent = Agent4ExecutorEvaluator(memory=memory)

    result = safe_agent_call(
        agent.execute, Agent4Output, "agent4",
        state["scan_id"], state["agent3_output"],
    )
    state["agent4_output"] = result
    state["should_retry"] = result.should_retry
    state["retry_context"] = result.retry_context

    successes = len(result.successful_exploits)
    total = len(result.attempts)
    _emit(
        f"Agent 4 ✓ — {total} attempts, {successes} successes, "
        f"retry={'yes' if result.should_retry else 'no'}",
        "green" if successes > 0 else "yellow",
    )
    _checkpoint(state, "agent4")
    return state


def run_agent5(state: PipelineState) -> PipelineState:
    """Agent 5: Patch Generator — break-risk first."""
    from agents.agent5_patch_generator import Agent5PatchGenerator
    from gate.human_approval import HumanApprovalGate
    from guardrails.safe_call import safe_agent_call

    _signal(state, "A5", "Agent 5: Generating patches with break-risk analysis…")
    agent = Agent5PatchGenerator()

    # Gather hypotheses
    hypotheses = state.get("approved_findings", [])
    if not hypotheses and state.get("agent2_output"):
        hypotheses = state["agent2_output"].hypotheses

    state["agent5_output"] = safe_agent_call(
        agent.generate, Agent5Output, "agent5",
        state["scan_id"],
        hypotheses,
        exploit_results=state.get("agent4_output"),
        repo_path=state["repo_path"],
    )

    # Approve patches through human gate
    auto_approve = os.getenv("AUTO_APPROVE", "false").lower() in ("true", "1", "yes")
    gate = HumanApprovalGate(auto_approve=auto_approve)
    for patch in state["agent5_output"].patches:
        gate.approve_patch(patch)

    _emit(
        f"Agent 5 ✓ — {len(state['agent5_output'].patches)} patches "
        f"(overall risk: {state['agent5_output'].overall_break_risk.value})",
        "green",
    )
    _checkpoint(state, "agent5")
    return state


def run_agent6(state: PipelineState) -> PipelineState:
    """Agent 6: Runtime Validator — regression + replay + report."""
    from agents.agent6_runtime_validator import Agent6RuntimeValidator
    from memory.attack_memory import create_memory_store
    from memory.scan_history import ScanHistory
    from guardrails.safe_call import safe_agent_call

    _signal(state, "agent6", "Running final validation + generating audit report…")

    memory = create_memory_store(state.get("memory_backend", "sqlite"))
    history = ScanHistory()

    agent = Agent6RuntimeValidator(memory=memory, scan_history=history)

    state["agent6_output"] = safe_agent_call(
        agent.validate, Agent6Output, "agent6",
        scan_id=state["scan_id"],
        repo_path=state["repo_path"],
        agent1_output=state["agent1_output"],
        agent2_output=state["agent2_output"],
        agent3_output=state.get("agent3_output"),
        agent4_output=state.get("agent4_output"),
        agent5_output=state["agent5_output"],
        dismissed_findings=state.get("dismissed_findings"),
        secrets_redacted_count=state.get("secrets_redacted_count", 0),
    )

    state["completed"] = True

    risk = state["agent6_output"].overall_risk_score
    _emit(
        f"Agent 6 ✓ — risk score: {risk}/10, "
        f"duration: {state['agent6_output'].scan_duration_seconds:.1f}s",
        "green" if risk < 5 else "red bold",
    )
    _checkpoint(state, "agent6")
    return state


# ─────────────────────────────────────────────────────────────
# Conditional Edge Logic — Smart Loop Exit
# ─────────────────────────────────────────────────────────────

def should_exploit(state: PipelineState) -> str:
    """After triage: proceed to exploit or skip to patch."""
    if state.get("triage_approved"):
        return "agent3"
    _emit("No findings approved for exploitation — skipping to patches", "yellow")
    return "agent5"


def should_loop(state: PipelineState) -> str:
    """
    Smart loop exit — not just a hard cutoff.

    Exit conditions (in priority order):
      1. Agent4 found a success         → proceed_to_patch
      2. Max loops reached              → exit_unconfirmed
      3. Best strategy score < 0.25     → exit_unconfirmed (early exit)
      4. Agent4 wants retry             → loop_to_planner
      5. Default                        → proceed_to_patch
    """
    current = state.get("current_loop", 0)
    max_loops = state.get("max_loops", 5)

    # 1. Success found — no need to loop
    agent4 = state.get("agent4_output")
    if agent4 and agent4.successful_exploits:
        _emit(
            f"Exploit success found — proceeding to patches",
            "green bold",
        )
        state["loop_exit_reason"] = "exploit_success"
        return "agent5"

    # 2. Max loops reached
    if current >= max_loops:
        _emit(
            f"Max loop limit ({max_loops}) reached — exiting as unconfirmed",
            "yellow",
        )
        state["loop_exit_reason"] = f"max_loops_reached ({max_loops})"
        return "agent5"

    # 3. Strategy score below threshold — no good strategies left
    best_score = state.get("best_strategy_score", 1.0)
    if best_score < STRATEGY_EXIT_THRESHOLD:
        _emit(
            f"Best strategy score ({best_score:.2f}) below threshold "
            f"({STRATEGY_EXIT_THRESHOLD}) — no viable strategies remain",
            "yellow",
        )
        state["loop_exit_reason"] = (
            f"strategy_exhausted (best_score={best_score:.2f} "
            f"< threshold={STRATEGY_EXIT_THRESHOLD})"
        )
        return "agent5"

    # 4. Agent4 wants to retry
    if state.get("should_retry", False):
        state["current_loop"] = current + 1
        _emit(
            f"Agent4→Agent3 retry: loop {current + 1}/{max_loops} "
            f"(best score: {best_score:.2f})",
            "cyan",
        )
        return "agent3"

    # 5. Default — proceed to patches
    state["loop_exit_reason"] = "agent4_no_retry"
    return "agent5"


# ─────────────────────────────────────────────────────────────
# Graph Construction
# ─────────────────────────────────────────────────────────────

def build_pipeline():
    """
    Build the LangGraph pipeline with smart loop exit.

    Flow:
      preflight → agent1 → agent2 → triage_gate
        → [approved?] → agent3 → agent4
          → [should_loop?]
              → agent3 (loop — if retry AND score > threshold AND loops < max)
              → agent5 (otherwise — success, exhausted, or max loops)
          → agent5 → agent6
        → [not approved] → agent5 → agent6

    Returns a compiled LangGraph StateGraph.
    """
    try:
        from langgraph.graph import StateGraph, END
    except ImportError:
        logger.error(
            "langgraph not installed. Install with: pip install langgraph"
        )
        raise

    graph = StateGraph(PipelineState)

    # Add nodes
    graph.add_node("preflight", run_preflight)
    graph.add_node("agent1", run_agent1)
    graph.add_node("agent2", run_agent2)
    graph.add_node("triage_gate", run_triage_gate)
    graph.add_node("agent3", run_agent3)
    graph.add_node("agent4", run_agent4)
    graph.add_node("agent5", run_agent5)
    graph.add_node("agent6", run_agent6)

    # Set entry point
    graph.set_entry_point("preflight")

    # Linear edges
    graph.add_edge("preflight", "agent1")
    graph.add_edge("agent1", "agent2")
    graph.add_edge("agent2", "triage_gate")

    # Conditional: triage → exploit or skip
    graph.add_conditional_edges(
        "triage_gate",
        should_exploit,
        {"agent3": "agent3", "agent5": "agent5"},
    )

    # Linear: agent3 → agent4
    graph.add_edge("agent3", "agent4")

    # Conditional: smart loop exit
    graph.add_conditional_edges(
        "agent4",
        should_loop,
        {"agent3": "agent3", "agent5": "agent5"},
    )

    # Linear: agent5 → agent6 → END
    graph.add_edge("agent5", "agent6")
    graph.add_edge("agent6", END)

    return graph.compile()
