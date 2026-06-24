"""
schemas/agent_outputs.py — Session 1: Structured Output Enforcement

Every agent uses the Anthropic tool use API to return structured output.
All schemas exist as both Pydantic models (internal validation) and
Anthropic tool schemas (forced model output via tool_choice="required").

Dual confidence scoring:
  - static_confidence:  code-analysis certainty that the path exists
  - exploitability_confidence: certainty that an attacker can *reach* this path

Agent 3 gates on exploitability_confidence, not static_confidence.
"""

from __future__ import annotations

import json
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator


# ─────────────────────────────────────────────────────────────
# Enumerations
# ─────────────────────────────────────────────────────────────

class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AttackResult(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    PARTIAL = "partial"


class FailureClass(str, Enum):
    NOT_VULNERABLE = "not_vulnerable"
    INFRA_BLOCKED = "infra_blocked"
    NEEDS_AUTH = "needs_auth"
    PARTIAL_MATCH = "partial_match"
    TIMEOUT = "timeout"
    RATE_LIMITED = "rate_limited"


class PatchRiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TriageDecision(str, Enum):
    EXPLOIT = "exploit"
    SKIP = "skip"
    DEFER = "defer"
    MANUAL_REVIEW = "manual_review"


# ─────────────────────────────────────────────────────────────
# Core Building Blocks
# ─────────────────────────────────────────────────────────────

class ConfidenceScore(BaseModel):
    """Dual confidence scoring — separates code-path existence from reachability."""
    static_confidence: float = Field(
        ge=0.0, le=1.0,
        description="How sure the code analysis is that this vulnerable path exists"
    )
    exploitability_confidence: float = Field(
        ge=0.0, le=1.0,
        description="How sure we are this path is reachable from an attacker's position"
    )


class DataFlowNode(BaseModel):
    """A single node in a taint-flow trace."""
    file: str
    line: int
    expression: str
    node_type: str = Field(description="source | sink | transform | sanitizer")


# ─────────────────────────────────────────────────────────────
# Agent 1 — Context & Intel
# ─────────────────────────────────────────────────────────────

class RepoSummary(BaseModel):
    """Semantic summary of the repository's purpose and architecture."""
    system_type: str = Field(description="e-commerce backend | RAG pipeline | auth service | etc.")
    primary_purpose: str = Field(description="One sentence: what does this system do")
    user_types: list[str] = Field(description="anonymous | authenticated_user | admin | etc.")
    data_sensitivity: str = Field(description="handles PII + payment data | internal tooling | etc.")
    trust_boundaries: list[str] = Field(description="public API | internal admin panel | etc.")
    business_critical_flows: list[str] = Field(description="user registration | checkout | etc.")
    attack_surface_notes: str = Field(description="What an attacker would target first")
    summary_confidence: float = Field(ge=0.0, le=1.0, description="0.0 to 1.0 confidence score")


class TechStackItem(BaseModel):
    """Detected technology component."""
    name: str
    version: Optional[str] = None
    category: str = Field(description="framework | library | runtime | database | infra")
    detection_source: str = Field(description="package.json | import | config | dockerfile")


class CVEMatch(BaseModel):
    """A CVE matched against the detected stack."""
    cve_id: str
    severity: Severity
    cvss_score: float = Field(ge=0.0, le=10.0)
    affected_component: str
    affected_versions: str
    description: str
    exploit_available: bool = False
    data_source: str = Field(description="nvd | osv | github_advisory")


class ASTInsight(BaseModel):
    """Insight from AST/tree-sitter analysis."""
    file: str
    pattern: str = Field(description="What pattern was detected")
    context: str
    risk_indicator: str
    line_range: tuple[int, int]


class Agent1Output(BaseModel):
    """Agent 1 (Context & Intel): AST analysis + CVE enrichment."""
    scan_id: str
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    tech_stack: list[TechStackItem]
    stack_fingerprint: str = Field(
        description="Canonical fingerprint: 'nodejs:18.17.0|express:4.18.2|...'"
    )
    cve_matches: list[CVEMatch]
    ast_insights: list[ASTInsight]
    routes: list[dict] = Field(default_factory=list)
    entry_points: list[str] = Field(
        description="Identified attack surface entry points (routes, endpoints, CLI args)"
    )
    framework: str = "unknown"
    framework_version: str = ""
    languages: list[str] = Field(default_factory=list)
    packages: dict[str, str] = Field(default_factory=dict)
    file_manifest: dict[str, int] = Field(
        description="Map of file path → token count for budget tracking"
    )
    repo_summary: Optional[RepoSummary] = None
    warnings: list[str] = Field(default_factory=list)

Agent1Output.model_rebuild()


# ─────────────────────────────────────────────────────────────
# Agent 2 — Vulnerability Analyst
# ─────────────────────────────────────────────────────────────

class StaticFinding(BaseModel):
    """Raw finding from a static analysis tool."""
    tool: str = Field(description="semgrep | bandit | codeql")
    rule_id: str
    file: str
    line: int
    message: str
    severity: Severity
    snippet: str
    cwe: Optional[str] = None


class VulnHypothesis(BaseModel):
    """
    A reasoned vulnerability hypothesis with dual confidence scoring.
    
    The why_not_vulnerable field is REQUIRED — agents must explain
    non-findings to build a complete picture.
    """
    hypothesis_id: str
    hypothesis: str
    reason: str
    attack_surface: str
    confidence: ConfidenceScore
    data_flow_trace: list[DataFlowNode] = Field(default_factory=list)
    why_not_vulnerable: str = Field(
        description="Required — explain what would prevent exploitation, "
                    "even if confidence is high"
    )
    severity: Severity
    exploitability_notes: str = Field(
        description="What controls exist, what would need to be true for exploitation"
    )
    related_cves: list[str] = Field(default_factory=list)
    static_findings: list[str] = Field(
        default_factory=list,
        description="IDs of raw static findings that support this hypothesis"
    )


class TriageItem(BaseModel):
    """An item presented to the user during interactive triage."""
    hypothesis_id: str
    severity: Severity
    confidence: ConfidenceScore
    summary: str
    recommended_action: TriageDecision
    user_decision: Optional[TriageDecision] = None
    user_notes: Optional[str] = None


class Agent2Output(BaseModel):
    """Agent 2 (Vuln Analyst): Analysis results + triage manifest."""
    scan_id: str
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    static_findings: list[StaticFinding]
    hypotheses: list[VulnHypothesis]
    triage_manifest: list[TriageItem]
    codeql_pending: bool = Field(
        default=False,
        description="True if CodeQL results haven't merged yet"
    )
    total_files_analyzed: int
    analysis_duration_seconds: float


# ─────────────────────────────────────────────────────────────
# Agent 3 — Strategy Planner
# ─────────────────────────────────────────────────────────────

class ExploitStep(BaseModel):
    """A single step in an exploit plan."""
    step_number: int
    action: str
    tool: str = Field(description="httpx | nmap | manual | custom_script")
    target: str
    method: str = "GET"
    headers: Optional[dict[str, str]] = None
    parameters: Optional[dict[str, Any]] = None
    payload: Optional[str] = None
    expected_indicator: str = Field(
        description="What response/behavior would confirm success"
    )
    poc_curl: Optional[str] = Field(
        default=None,
        description="Human-readable curl command for this step"
    )
    fallback: Optional[str] = None


class ExploitPlan(BaseModel):
    """A full exploit plan for a hypothesis, with memory-weighted priority."""
    plan_id: str
    hypothesis_id: str
    attack_family: str = Field(
        description="sqli | xss | auth_bypass | ssrf | rce | path_traversal | ..."
    )
    priority_score: float = Field(
        ge=0.0, le=1.0,
        description="Memory-weighted priority: penalized if similar attacks failed"
    )
    steps: list[ExploitStep]
    preconditions: list[str]
    pivot_rationale: str = Field(
        description="Why this attack vector was chosen given prior failures"
    )
    estimated_noise_level: str = Field(
        description="low | medium | high — how detectable is this attack"
    )
    poc_curl: Optional[str] = Field(
        default=None,
        description="Full aggregate human-readable PoC (curl or script)"
    )


class Agent3Output(BaseModel):
    """Agent 3 (Strategy Planner): Exploit plans with memory-weighted ranking."""
    scan_id: str
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    plans: list[ExploitPlan]
    skipped_families: list[dict[str, str]] = Field(
        default_factory=list,
        description="Attack families skipped and why (memory-based or triage)"
    )
    loop_iteration: int = Field(
        default=1,
        description="Current iteration in the Agent4→Agent3 retry loop"
    )
    memory_summary: dict[str, Any] = Field(
        default_factory=dict,
        description="Summary of attack memory state informing this plan"
    )


# ─────────────────────────────────────────────────────────────
# Agent 4 — Executor & Evaluator
# ─────────────────────────────────────────────────────────────

class AttackAttempt(BaseModel):
    """
    A single exploit attempt with enriched failure classification.
    
    failure_class distinguishes genuine non-vulns from infra blocks:
      - not_vulnerable: the endpoint genuinely isn't vulnerable
      - infra_blocked: WAF, rate limiter, or firewall stopped us
      - needs_auth: authentication required but not provided
      - partial_match: partial success, further pivoting needed
    """
    attempt_id: str
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    plan_id: str
    target: str
    attack_type: str
    attack_family: str = Field(
        description="e.g. sqli, xss, auth_bypass — for family-level penalization"
    )
    payload: str
    result: AttackResult
    failure_class: FailureClass = FailureClass.NOT_VULNERABLE
    failure_reason: str = ""
    infra_indicators: list[str] = Field(
        default_factory=list,
        description="WAF signatures, rate limit headers, auth challenges seen"
    )
    response_indicators: list[str] = Field(
        default_factory=list,
        description="Response patterns that inform next-step reasoning"
    )
    response_code: Optional[int] = None
    response_time_ms: Optional[float] = None
    response_body: Optional[str] = Field(
        None,
        description="Raw response body (truncated)"
    )
    evidence: Optional[str] = Field(
        None,
        description="Captured evidence on success/partial (sanitized)"
    )


class PivotReasoning(BaseModel):
    """Chain-of-Thought reasoning for why the agent pivoted strategies."""
    from_plan_id: str
    to_plan_id: Optional[str] = None
    reasoning: str
    failure_analysis: str
    new_hypothesis: Optional[str] = None


class Agent4Output(BaseModel):
    """Agent 4 (Executor & Evaluator): Exploit results + pivot reasoning."""
    scan_id: str
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    attempts: list[AttackAttempt]
    pivot_reasoning: list[PivotReasoning] = Field(default_factory=list)
    successful_exploits: list[str] = Field(
        default_factory=list,
        description="List of attempt_ids that succeeded"
    )
    should_retry: bool = Field(
        default=False,
        description="True if Agent4 wants Agent3 to re-plan with new intel"
    )
    retry_context: Optional[str] = Field(
        None,
        description="Context for Agent3 if should_retry is True"
    )
    loop_iteration: int = 1


# ─────────────────────────────────────────────────────────────
# Agent 5 — Patch Generator
# ─────────────────────────────────────────────────────────────

class BreakRisk(BaseModel):
    """Analysis of what a proposed patch might break."""
    risk_level: PatchRiskLevel
    affected_components: list[str]
    description: str
    mitigation: str
    test_recommendations: list[str]


class PatchProposal(BaseModel):
    """A unified-diff patch with break-risk analysis."""
    patch_id: str
    vulnerability_id: str = Field(description="hypothesis_id or attempt_id this fixes")
    file: str
    unified_diff: str
    break_risk: BreakRisk
    explanation: str = Field(
        description="Human-readable explanation of what this patch does and why"
    )
    requires_human_approval: bool = True
    human_approved: Optional[bool] = None
    approval_notes: Optional[str] = None


class Agent5Output(BaseModel):
    """Agent 5 (Patch Generator): Break-risk-first patches with approval."""
    scan_id: str
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    patches: list[PatchProposal]
    overall_break_risk: PatchRiskLevel
    dependencies_affected: list[str] = Field(default_factory=list)


# ─────────────────────────────────────────────────────────────
# Agent 6 — Runtime Validator
# ─────────────────────────────────────────────────────────────

class RegressionResult(BaseModel):
    """Result of running existing tests after patching."""
    test_suite: str
    total_tests: int
    passed: int
    failed: int
    errors: list[str] = Field(default_factory=list)
    duration_seconds: float


class ExploitReplayResult(BaseModel):
    """Result of replaying a successful exploit against patched code."""
    attempt_id: str
    original_result: AttackResult
    replay_result: AttackResult
    patch_effective: bool
    notes: str


    recommendation: str


class DeltaReportEntry(BaseModel):
    """A single entry in the delta-aware audit report."""
    vulnerability_id: str
    severity: Severity
    status: str = Field(description="fixed | mitigated | unresolved | new_regression")
    confidence: ConfidenceScore
    patch_id: Optional[str] = None
    evidence_summary: str
    recommendation: str


class AdversarialProbeResult(BaseModel):
    """Result of a single adversarial probe variant."""
    probe_id: str
    description: str
    passed: bool
    detail: str
    is_dynamic: bool = False
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())


class Agent6Output(BaseModel):
    """Agent 6 (Runtime Validator): Regression + replay + delta report."""
    scan_id: str
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    regression_results: list[RegressionResult]
    replay_results: list[ExploitReplayResult]
    probe_results: list[AdversarialProbeResult] = Field(default_factory=list)
    delta_report: list[DeltaReportEntry]
    overall_risk_score: float = Field(ge=0.0, le=10.0)
    executive_summary: str
    scan_duration_seconds: float
    secrets_redacted_count: int = Field(
        default=0,
        description="Number of secrets redacted during scan — this is a finding too"
    )
    functional_check_passed: bool = True
    functional_check_detail: str = ""


class PatchValidationResult(BaseModel):
    """Result of adversarial patch verification (separate from preflight ValidationResult)."""
    patch_validated: bool
    regression_passed: bool
    exploit_replay_failed: bool = False
    probe_summary: dict[str, Any] = Field(
        default_factory=dict,
        description="{total, blocked, bypassed} counts from adversarial probes"
    )
    repatch_attempts: int = 0
    final_report: dict[str, Any] = Field(default_factory=dict)


# ─────────────────────────────────────────────────────────────
# Pre-flight & Utility Schemas
# ─────────────────────────────────────────────────────────────

class PreflightConfig(BaseModel):
    """Configuration for preflight validation."""
    max_uncompressed_mb: int = 500
    max_tokens_per_file: int = 8000
    allowed_extensions: list[str] = Field(default_factory=lambda: [
        ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb",
        ".php", ".c", ".cpp", ".h", ".cs", ".rs", ".swift", ".kt",
        ".html", ".css", ".sql", ".yml", ".yaml", ".json", ".xml",
        ".toml", ".cfg", ".ini", ".env", ".sh", ".bash", ".dockerfile",
        ".tf", ".hcl", ".md", ".txt", ".lock",
    ])
    injection_density_threshold: float = 0.15
    binary_strip_extensions: list[str] = Field(default_factory=lambda: [
        ".exe", ".dll", ".so", ".dylib", ".o", ".a", ".bin",
        ".img", ".iso", ".png", ".jpg", ".jpeg", ".gif", ".bmp",
        ".svg", ".ico", ".mp3", ".mp4", ".avi", ".mov", ".wav",
        ".zip", ".tar", ".gz", ".bz2", ".7z", ".rar",
        ".woff", ".woff2", ".ttf", ".eot", ".otf",
        ".pyc", ".pyo", ".class", ".jar",
    ])


class ValidationResult(BaseModel):
    """Result of preflight validation."""
    safe: bool
    resolved_path: Optional[str] = None
    warnings: list[str] = Field(default_factory=list)
    stats: dict[str, Any] = Field(default_factory=dict)
    flagged_files: list[str] = Field(
        default_factory=list,
        description="Files flagged for potential prompt injection content"
    )
    stripped_files: list[str] = Field(
        default_factory=list,
        description="Binary/irrelevant files that were stripped"
    )
    truncated_files: list[str] = Field(
        default_factory=list,
        description="Files that were truncated due to token cap"
    )
    secrets_found: int = 0


class ScrubResult(BaseModel):
    """Result of secret scrubbing."""
    content: str
    redactions: list[str] = Field(
        default_factory=list,
        description="Types of secrets that were redacted"
    )
    redaction_count: int = 0


# ─────────────────────────────────────────────────────────────
# Tool Output Schemas
# ─────────────────────────────────────────────────────────────

class SemgrepFinding(BaseModel):
    rule_id: str
    file: str
    line: int
    end_line: Optional[int] = None
    message: str
    severity: Severity
    snippet: str
    cwe: Optional[str] = None
    owasp: Optional[str] = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class BanditFinding(BaseModel):
    test_id: str
    test_name: str
    file: str
    line: int
    severity: Severity
    confidence: str = Field(description="HIGH | MEDIUM | LOW")
    issue_text: str
    snippet: str
    cwe: Optional[str] = None


class CodeQLFinding(BaseModel):
    query_id: str
    file: str
    line: int
    message: str
    severity: Severity
    source: Optional[DataFlowNode] = None
    sink: Optional[DataFlowNode] = None
    path_nodes: list[DataFlowNode] = Field(default_factory=list)
    cwe: Optional[str] = None


class ScanResult(BaseModel):
    """Nmap scan result."""
    host: str
    ports: list[dict[str, Any]]
    os_detection: Optional[str] = None
    services: list[dict[str, str]] = Field(default_factory=list)
    scan_time_seconds: float = 0.0


class RawResponse(BaseModel):
    """HTTP response from exploit payload delivery."""
    status_code: int
    headers: dict[str, str]
    body: str = Field(description="Truncated to 10KB max")
    response_time_ms: float
    error: Optional[str] = None


class CVE(BaseModel):
    """NVD/OSV CVE entry."""
    cve_id: str
    description: str
    severity: Severity
    cvss_score: float = Field(ge=0.0, le=10.0)
    affected_versions: str
    references: list[str] = Field(default_factory=list)
    exploit_available: bool = False
    published_date: Optional[str] = None
    data_source: str = "nvd"


# ─────────────────────────────────────────────────────────────
# Anthropic Tool Schema Generator
# ─────────────────────────────────────────────────────────────

def pydantic_to_anthropic_tool(
    model: type[BaseModel],
    tool_name: str,
    description: str,
) -> dict[str, Any]:
    """
    Convert a Pydantic model into an Anthropic tool schema
    for forced structured output via tool_choice="required".
    
    Usage:
        tool = pydantic_to_anthropic_tool(
            Agent2Output,
            "submit_vulnerability_analysis",
            "Submit the vulnerability analysis results"
        )
    """
    schema = model.model_json_schema()
    
    # Clean up schema for Anthropic compatibility
    cleaned = _clean_schema_for_anthropic(schema)
    
    return {
        "name": tool_name,
        "description": description,
        "input_schema": cleaned,
    }


def _clean_schema_for_anthropic(schema: dict[str, Any]) -> dict[str, Any]:
    """
    Recursively clean a JSON Schema for Anthropic tool use compatibility.
    
    - Resolves $ref/$defs inline
    - Removes unsupported keywords
    - Ensures all objects have explicit 'type': 'object'
    """
    defs = schema.pop("$defs", {})
    
    def resolve(node: Any) -> Any:
        if isinstance(node, dict):
            # Resolve $ref
            if "$ref" in node:
                ref_path = node["$ref"].split("/")[-1]
                if ref_path in defs:
                    return resolve(defs[ref_path])
                return {"type": "string"}
            
            resolved = {}
            for k, v in node.items():
                if k in ("title", "examples", "default"):
                    continue  # Strip unsupported keywords
                resolved[k] = resolve(v)
            
            # Handle anyOf (Optional types)
            if "anyOf" in resolved:
                non_null = [t for t in resolved["anyOf"] if t.get("type") != "null"]
                if len(non_null) == 1:
                    merged = {**resolved, **non_null[0]}
                    merged.pop("anyOf", None)
                    return merged
            
            return resolved
        
        if isinstance(node, list):
            return [resolve(item) for item in node]
        
        return node
    
    return resolve(schema)


# ─────────────────────────────────────────────────────────────
# Pre-built Tool Definitions for Each Agent
# ─────────────────────────────────────────────────────────────

AGENT_TOOLS = {
    "agent1_context_intel": pydantic_to_anthropic_tool(
        Agent1Output,
        "submit_context_analysis",
        "Submit the codebase context analysis including tech stack, CVEs, and AST insights",
    ),
    "agent2_vuln_analyst": pydantic_to_anthropic_tool(
        Agent2Output,
        "submit_vulnerability_analysis",
        "Submit the vulnerability analysis with hypotheses and triage manifest",
    ),
    "agent3_strategy_planner": pydantic_to_anthropic_tool(
        Agent3Output,
        "submit_exploit_plans",
        "Submit memory-weighted exploit plans with pivot rationale",
    ),
    "agent4_executor_evaluator": pydantic_to_anthropic_tool(
        Agent4Output,
        "submit_exploit_results",
        "Submit exploit execution results with failure classification and pivot reasoning",
    ),
    "agent5_patch_generator": pydantic_to_anthropic_tool(
        Agent5Output,
        "submit_patches",
        "Submit patch proposals with break-risk analysis",
    ),
    "agent6_runtime_validator": pydantic_to_anthropic_tool(
        Agent6Output,
        "submit_validation_report",
        "Submit the final validation report with regression, replay, and delta analysis",
    ),
}


def get_tool_for_agent(agent_name: str) -> dict[str, Any]:
    """Get the Anthropic tool schema for a specific agent."""
    if agent_name not in AGENT_TOOLS:
        raise ValueError(
            f"Unknown agent: {agent_name}. "
            f"Available: {list(AGENT_TOOLS.keys())}"
        )
# ─────────────────────────────────────────────────────────────
# Repo Summary Tool Logic
# ─────────────────────────────────────────────────────────────

REPO_SUMMARY_TOOL = {
    "type": "function",
    "function": {
        "name": "submit_repo_summary",
        "description": "Submit a semantic summary of what the repository does",
        "parameters": {
            "type": "object",
            "properties": {
                "system_type":              {"type": "string"},
                "primary_purpose":          {"type": "string"},
                "user_types":               {"type": "array", "items": {"type": "string"}},
                "data_sensitivity":         {"type": "string"},
                "trust_boundaries":         {"type": "array", "items": {"type": "string"}},
                "business_critical_flows":  {"type": "array", "items": {"type": "string"}},
                "attack_surface_notes":     {"type": "string"},
                "summary_confidence":       {"type": "number"},
            },
            "required": [
                "system_type", "primary_purpose", "user_types",
                "data_sensitivity", "trust_boundaries",
                "business_critical_flows", "attack_surface_notes",
                "summary_confidence"
            ]
        }
    }
}
