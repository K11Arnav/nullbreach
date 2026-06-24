import pytest
from backend.agents.confidence import calculate_static_confidence, SinkType

def test_high_confidence_flow():
    # Semgrep + CodeQL, has both source and sink, executive sink, no mitigations
    breakdown = calculate_static_confidence(
        tools_involved=["semgrep", "codeql"],
        has_source=True,
        has_sink=True,
        taint_steps=3,
        sink_type=SinkType.EXECUTIVE,
        mitigating_controls=[]
    )
    
    assert breakdown.tool_corroboration_score >= 0.8
    assert breakdown.taint_completeness_score >= 0.9
    assert breakdown.sink_reliability_score == 1.0
    assert breakdown.final_static_confidence >= 0.8

def test_low_confidence_flow():
    # Only bandit, no source, passive sink, has mitigations
    breakdown = calculate_static_confidence(
        tools_involved=["bandit"],
        has_source=False,
        has_sink=True,
        taint_steps=0,
        sink_type=SinkType.PASSIVE,
        mitigating_controls=["auth"]
    )
    
    assert breakdown.tool_corroboration_score == 0.2
    assert breakdown.taint_completeness_score == 0.3
    assert breakdown.sink_reliability_score == 0.4
    assert breakdown.mitigating_control_penalty == 0.2
    assert breakdown.final_static_confidence <= 0.3

def test_mitigation_penalty():
    # Same base as above but with 4 mitigations
    breakdown = calculate_static_confidence(
        tools_involved=["semgrep"],
        has_source=True,
        has_sink=True,
        taint_steps=2,
        sink_type=SinkType.EXECUTIVE,
        mitigating_controls=["auth", "validation", "waf", "sandbox"]
    )
    
    # Tool: 0.3*0.4=0.12
    # Taint: 0.8*0.4=0.32
    # Sink: 1.0*0.2=0.20
    # Raw: 0.64
    # Penalty: 4 * 0.2 = 0.8
    # Final: 0.0 (max(0.0, 0.64-0.8))
    assert breakdown.mitigating_control_penalty == 0.8
    assert breakdown.final_static_confidence == 0.0
