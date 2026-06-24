"""
backend/agents/confidence.py — Deterministic, corroboration-based confidence scoring.

Replaces the LLM "guess" with a score derived from:
1. Tool Corroboration (Semgrep + Bandit + CodeQL + Cerebras)
2. Taint Trace Completeness (Source -> Transform -> Sink)
3. Sink Classification (Executive vs. Passive)
4. Mitigating Control Detection (Penalties)
"""

from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field

class SinkType(Enum):
    EXECUTIVE = "executive"  # os.system, subprocess, eval, execute (High Risk)
    PASSIVE = "passive"      # logging, internal state, view rendering (Lower Risk)
    UNKNOWN = "unknown"

class ConfidenceBreakdown(BaseModel):
    tool_corroboration_score: float = Field(ge=0.0, le=1.0)
    taint_completeness_score: float = Field(ge=0.0, le=1.0)
    sink_reliability_score: float = Field(ge=0.0, le=1.0)
    mitigating_control_penalty: float = Field(ge=0.0, le=1.0)
    final_static_confidence: float = Field(ge=0.0, le=1.0)

def calculate_static_confidence(
    tools_involved: List[str],
    has_source: bool,
    has_sink: bool,
    taint_steps: int,
    sink_type: SinkType,
    mitigating_controls: List[str],
) -> ConfidenceBreakdown:
    # 1. Tool Corroboration (Max 1.0)
    # Weights: CodeQL=0.5, Semgrep=0.3, Bandit=0.2, Heuristic/LLM=0.1
    corrob_weights = {
        "codeql": 0.5,
        "semgrep": 0.3,
        "bandit": 0.2,
        "heuristic": 0.1,
        "llm": 0.1
    }
    tool_score = sum(corrob_weights.get(t.lower(), 0.05) for t in tools_involved)
    tool_score = min(1.0, tool_score)

    # 2. Taint Completeness (Max 1.0)
    # Source+Sink = 0.6, Each additional step adds 0.1 up to 1.0
    taint_score = 0.0
    if has_source and has_sink:
        taint_score = 0.6 + (min(4, taint_steps) * 0.1)
    elif has_sink:
        taint_score = 0.3
    
    # 3. Sink Reliability
    sink_score = 1.0 if sink_type == SinkType.EXECUTIVE else 0.4
    if sink_type == SinkType.UNKNOWN:
        sink_score = 0.2

    # 4. Mitigating Controls (Penalties)
    # Each control reduces score by 0.2
    penalty = len(mitigating_controls) * 0.2
    penalty = min(0.8, penalty)

    # Final Weighted Computation
    # 40% Tool, 40% Taint, 20% Sink, minus Penalty
    raw_final = (tool_score * 0.4) + (taint_score * 0.4) + (sink_score * 0.2)
    final_score = max(0.0, min(1.0, raw_final - penalty))

    return ConfidenceBreakdown(
        tool_corroboration_score=round(tool_score, 2),
        taint_completeness_score=round(taint_score, 2),
        sink_reliability_score=round(sink_score, 2),
        mitigating_control_penalty=round(penalty, 2),
        final_static_confidence=round(final_score, 2)
    )

def build_confidence_prompt_context(breakdown: ConfidenceBreakdown) -> str:
    """Returns a string to be injected into the Agent 2 prompt."""
    return (
        f"CONFIDENCE BREAKDOWN (Deterministic):\n"
        f"- Tool Corroboration: {breakdown.tool_corroboration_score}\n"
        f"- Taint Completeness: {breakdown.taint_completeness_score}\n"
        f"- Sink Reliability: {breakdown.sink_reliability_score}\n"
        f"- Mitigating Control Penalty: -{breakdown.mitigating_control_penalty}\n"
        f"==> FINAL STATIC CONFIDENCE: {breakdown.final_static_confidence}\n\n"
        "Use this as the baseline for your 'static_confidence' field. "
        "If you deviate more than 0.2 from this score, you must explain why in 'exploitability_notes'."
    )
