"""
graph/pipeline.py — LangGraph Pipeline Definition

Orchestrates the NullBreach autonomous pentesting scan using LangGraph.
Replaces the old manual state-machine with a compiled graph with checkpointing.
"""

from __future__ import annotations

import os
# Fix for LangGraph MsgPack deserialization warnings
os.environ["LANGGRAPH_ALLOWED_MSGPACK_MODULES"] = "backend.models.agent_outputs"

import logging
from datetime import datetime, timezone
from typing import Any, Callable, Optional, cast

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, StateGraph
from backend.orchestrator.nodes import (
    executor_evaluator_node,
    context_agent_node,
    strategy_planner_node,
    executor_evaluator_node,
    human_gate_node,
    patch_generator_node,
    preflight_node,
    vulnerability_analyst_node,
    runtime_validator_node,
    STRATEGY_EXIT_THRESHOLD,
)
from backend.orchestrator.scan_state import SecurityState
from backend.orchestrator.emitter import EmitterRegistry


logger = logging.getLogger(__name__)


def should_proceed_from_gate(state: SecurityState) -> str:
    """Conditional edge after human triage."""
    if state.get("approved_findings"):
        return "strategy_planner"
    return "runtime_validator"


def should_triage(state: SecurityState) -> str:
    """Decisional router for Agent 2 output."""
    agent2_out = state.get("agent2_output")
    if agent2_out and agent2_out.hypotheses:
        return "human_gate"
    return "runtime_validator"


def strategy_router(state: SecurityState) -> str:
    """
    Decisional router for strategy_planner_node.
    Can route to:
    - executor_evaluator (validate exploitability)
    - patch_generator (generate patch)
    - runtime_validator (complete)
    """
    decision = state.get("planner_decision", "complete")
    if decision == "exploit":
        return "executor_evaluator"
    if decision == "patch":
        return "patch_generator"
    return "runtime_validator"


def loop_router(state: SecurityState) -> str:
    """Exploit loop router for executor_evaluator_node."""
    if state.get("exploit_confirmed") or not state.get("should_retry"):
        return "patch_generator"
    
    loop_count = state.get("loop_count", 0)
    max_loops = state.get("max_loops", 3)
    if loop_count >= max_loops:
        return "patch_generator"
        
    return "strategy_planner"


def build_pipeline():
    """
    Builds and compiles the LangGraph state machine for a scan.
    Strictly follows requested architecture:
    preflight -> context (A1) -> vuln_analyst (A2) -> human_gate (GATE)
    -> strategy (A3) --[conditional]--> executor (A4) / patcher (A5) -> audit (A6)
    """
    workflow = StateGraph(SecurityState)  # type: ignore

    # 1. Add Nodes
    workflow.add_node("preflight", preflight_node)
    workflow.add_node("context_agent", context_agent_node)
    workflow.add_node("vulnerability_analyst", vulnerability_analyst_node)
    workflow.add_node("human_gate", human_gate_node)
    workflow.add_node("strategy_planner", strategy_planner_node)
    workflow.add_node("executor_evaluator", executor_evaluator_node)
    workflow.add_node("patch_generator", patch_generator_node)
    workflow.add_node("runtime_validator", runtime_validator_node)

    # 2. Define Flow
    workflow.set_entry_point("preflight")

    workflow.add_edge("preflight", "context_agent")
    workflow.add_edge("context_agent", "vulnerability_analyst")
    
    # Skip triage if no findings
    workflow.add_conditional_edges(
        "vulnerability_analyst",
        should_triage,
        {
            "human_gate": "human_gate",
            "runtime_validator": "runtime_validator",
        },
    )

    # Gate decision
    workflow.add_conditional_edges(
        "human_gate",
        should_proceed_from_gate,
        {
            "strategy_planner": "strategy_planner",
            "runtime_validator": "runtime_validator",
        },
    )

    # Strategy decision (A3 Routing)
    workflow.add_conditional_edges(
        "strategy_planner",
        strategy_router,
        {
            "executor_evaluator": "executor_evaluator",
            "patch_generator": "patch_generator",
            "runtime_validator": "runtime_validator",
        },
    )

    # Loop back or proceed (A4 Routing)
    workflow.add_conditional_edges(
        "executor_evaluator",
        loop_router,
        {
            "strategy_planner": "strategy_planner",
            "patch_generator": "patch_generator",
        },
    )

    workflow.add_edge("patch_generator", "runtime_validator")
    workflow.add_edge("runtime_validator", END)

    # 3. Compile with Persistence
    checkpointer = MemorySaver()
    return workflow.compile(
        checkpointer=checkpointer,
        interrupt_before=["human_gate"]
    )


def create_initial_state(
    scan_id: str,
    repo_path: str,
    repo_url: str = "",
    emit_fn: Optional[Callable[[str, str, dict], Any]] = None,
    max_loops: int = 3,
    **kwargs,
) -> SecurityState:
    if emit_fn:
        EmitterRegistry.register(scan_id, emit_fn)

    initial_state = {
        "scan_id": scan_id,
        "repository_path": repo_path,
        "repo_url": repo_url,
        "audit_log": [],

        "errors": [],
        "triage_complete": False,
        "scan_status": "starting",
        "loop_count": 0,
        "max_loops": max_loops,
    }
    initial_state.update(kwargs)
    return cast(SecurityState, initial_state)
