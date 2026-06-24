"""
graph/scan_state.py — LangGraph Shared State

TypedDict used as the graph state for the NullBreach scan pipeline.
Each node reads what it needs and returns only the keys it updates.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, TypedDict


class SecurityState(TypedDict, total=False):
    """Shared state across all LangGraph nodes (Strict Architecture Enforcement)."""

    # ── Core ──────────────────────────────────────────────────
    scan_id: str
    repository_path: str   # Renamed from repo_path
    repo_url: str

    # ── Architecture Requirements ─────────────────────────────
    detected_stack: List[dict]        # Renamed from tech_stack
    dependency_info: dict            # Renamed from packages
    scan_results: List[dict]         # Renamed from hypotheses (A2 results)
    vulnerabilities: List[dict]      # Renamed from static_findings
    confidence_scores: Dict[str, float] # New Key
    planner_decision: str            # New Key for A3 logic
    generated_patches: List[dict]    # Renamed from patches
    validation_results: List[dict]   # Renamed from attack_attempts (A4 results)
    final_report: dict               # Renamed from audit_report

    # ── Legacy Metadata (Preserved for internal compatibility) ──
    preflight_passed: bool
    secrets_redacted: int
    files_scanned: int
    repo_fingerprint: str
    framework: str
    framework_version: str
    routes: List[dict]
    cve_advisories: List[dict]
    dynamic_probes: List[dict]
    entry_points: List[str]
    source_root: str
    file_manifest: Dict[str, int]
    repo_summary: Optional[dict]
    ast_insights: List[dict]
    stack_fingerprint: str
    languages: List[str]
    
    # Full agent output for downstream nodes
    agent1_output: Any
    agent2_output: Any
    agent3_output: Any
    agent4_output: Any
    agent5_output: Any
    agent6_output: Any

    # ── Gate ──────────────────────────────────────────────────
    approved_findings: List[dict]
    triage_complete: bool
    user_instructions: Optional[str]


    # ── Loop Control ──────────────────────────────────────────
    loop_count: int
    max_loops: int
    loop_exit_reason: str
    loop_exhausted: bool

    # ── A5 Patcher Extras ─────────────────────────────────────
    overall_risk: str

    # ── A6 Audit Extras ───────────────────────────────────────
    risk_score: float
    scan_status: str

    # ── Control ───────────────────────────────────────────────
    audit_log: List[dict]
    errors: List[str]

