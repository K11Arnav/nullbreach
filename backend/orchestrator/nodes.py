"""
graph/nodes.py — LangGraph Node Functions

Each node wraps existing agent logic and returns only the state keys it updates.
All nodes emit SSE events via EmitterRegistry (keyed by scan_id).
"""

from __future__ import annotations

import hashlib
import logging
import os
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.orchestrator.scan_state import SecurityState
from backend.orchestrator.emitter import EmitterRegistry

logger = logging.getLogger(__name__)


# Threshold for early exit from exploit loop if no good strategies remain
STRATEGY_EXIT_THRESHOLD = 0.25


# ─────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────

def _audit_entry(action: str, actor: str = "system", note: str = "") -> dict:
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "actor": actor,
        "note": note,
    }


async def _emit(state: SecurityState, agent_code: str, msg: str, *,
                detail: str = "", type: str = "info", payload: dict | None = None):
    """Emit an event through the SSE channel if an emit function is available."""
    scan_id = state.get("scan_id")
    if not scan_id:
        return
    
    emit_fn = EmitterRegistry.get(scan_id)
    if not emit_fn:
        return
        
    data: dict[str, Any] = {"message": msg, "detail": detail}
    if payload:
        data["payload"] = payload
        
    import inspect
    if inspect.iscoroutinefunction(emit_fn):
        await emit_fn(agent_code, type, data)
    else:
        emit_fn(agent_code, type, data)



# ─────────────────────────────────────────────────────────────
# Node 1: Pre-flight
# ─────────────────────────────────────────────────────────────

async def preflight_node(state: SecurityState) -> dict:
    """Validate repository, scrub secrets, enforce sandbox."""
    logger.info("[LangGraph] preflight_node started")
    from backend.services.preflight.validator import validate_repo
    from backend.services.preflight.secret_scrubber import scrub_directory, reset_redaction_log
    from backend.models.agent_outputs import PreflightConfig
    from backend.services.guardrails.sandbox_check import enforce_sandbox_mode

    audit_log = list(state.get("audit_log", []))
    audit_log.append(_audit_entry("Pre-flight started"))

    enforce_sandbox_mode()
    await _emit(state, "PF", "Pre-flight: validating repository…")

    config = PreflightConfig(
        max_uncompressed_mb=int(os.getenv("MAX_UNCOMPRESSED_MB", "500")),
        max_tokens_per_file=int(os.getenv("MAX_TOKENS_PER_FILE", "8000")),
    )

    repo_path = state["repository_path"]
    validation = validate_repo(repo_path, config)
    if validation.resolved_path:
        repo_path = validation.resolved_path

    if not validation.safe:
        audit_log.append(_audit_entry("Pre-flight failed", note="Unsafe repository"))
        raise RuntimeError("Pre-flight validation failed — aborting pipeline")

    # Secret scrubbing
    reset_redaction_log()
    scrub_result = scrub_directory(repo_path, use_detect_secrets=True)
    secrets_redacted = scrub_result.get("total_redactions", 0)

    # Repo fingerprint
    repo_id = state.get("repo_url") or repo_path
    repo_fingerprint = hashlib.sha256(repo_id.encode()).hexdigest()[:16]

    audit_log.append(_audit_entry(f"Pre-flight passed ✓ ({secrets_redacted} secrets redacted)"))
    await _emit(state, "PF", f"Pre-flight passed ✓ ({secrets_redacted} secrets redacted)")

    return {
        "repository_path": repo_path,
        "preflight_passed": True,
        "secrets_redacted": secrets_redacted,
        "files_scanned": validation.stats.get("total_files_remaining", 0),
        "repo_fingerprint": repo_fingerprint,
        "audit_log": audit_log,
    }


# ─────────────────────────────────────────────────────────────
# Node 2: Context + Intel (A1)
# ─────────────────────────────────────────────────────────────

async def context_agent_node(state: SecurityState) -> dict:
    """A1: Codebase scan, route detection, CVE fetch, Cerebras probe extraction."""
    logger.info("[LangGraph] context_agent_node started")
    from backend.agents.agent1_context_intel import (
        Agent1ContextIntel,
        fetch_dynamic_probes,
        extract_routes_regex,
        detect_framework,
        find_actual_source_root,
    )

    audit_log = list(state.get("audit_log", []))
    audit_log.append(_audit_entry("agent1", "Starting structural analysis and threat intelligence gathering"))
    await _emit(state, "A1", "Scanning codebase structure + querying CVEs…")

    scan_id = state["scan_id"]
    repo_path = state["repository_path"]

    agent = Agent1ContextIntel()

    # Emit wrapper matching the old pipeline's pattern
    async def _a1_emit(ac, et, p):
        await _emit(state, ac, p.get("message", ""),
                     detail=p.get("detail", ""), type=et,
                     payload=p.get("payload"))

    # Run Agent 1 core
    agent1_out = await agent.run(scan_id, repo_path, emit_fn=_a1_emit)

    # Extract stack dict for dynamic probe fetching
    stack_dict = {
        "framework": "",
        "framework_version": "",
        "packages": {},
        "language": "",
        "runtime": "",
        "runtime_version": "",
    }
    for item in agent1_out.tech_stack:
        if item.category == "framework":
            stack_dict["framework"] = item.name
            stack_dict["framework_version"] = item.version or ""
        elif item.category == "library":
            stack_dict["packages"][item.name] = item.version or ""
        elif item.category == "runtime":
            stack_dict["runtime"] = item.name
            stack_dict["runtime_version"] = item.version or ""

    # Detect primary language
    ext_counts: dict[str, int] = {}
    for f in Path(repo_path).rglob("*"):
        if f.is_file():
            ext = f.suffix.lower()
            ext_counts[ext] = ext_counts.get(ext, 0) + 1
    lang_map = {".py": "python", ".js": "javascript", ".ts": "javascript",
                ".go": "go", ".rb": "ruby", ".rs": "rust"}
    best_lang = "javascript"
    max_c = 0
    for e, c in ext_counts.items():
        if e in lang_map and c > max_c:
            best_lang = lang_map[e]
            max_c = c
    stack_dict["language"] = best_lang

    # Fetch dynamic probes
    dynamic_probes: list = []
    try:
        dynamic_probes = await fetch_dynamic_probes(
            stack_dict, scan_id,
            lambda code, tp, payload: _emit(state, code, payload.get("message", ""), type=tp),
        )
    except Exception as e:
        logger.warning("Dynamic probe fetch failed: %s", e)
        await _emit(state, "A1", f"Dynamic probes skipped: {e}", type="warn")

    # Serialise output for state
    routes = getattr(agent1_out, "routes", [])
    entry_points = getattr(agent1_out, "entry_points", [])
    tech_stack_dicts = [t.model_dump() for t in agent1_out.tech_stack]

    # Emit repo summary to UI
    repo_summary = getattr(agent1_out, "repo_summary", None)
    repo_summary_dict = repo_summary.model_dump() if repo_summary and hasattr(repo_summary, "model_dump") else None
    _a1_emit_fn = EmitterRegistry.get(state["scan_id"])
    if _a1_emit_fn and repo_summary_dict:
        summary_data = {**repo_summary_dict}
        summary_data.update({
            "routes": routes,
            "entry_points": entry_points,
            "languages": [t.name for t in agent1_out.tech_stack if t.category == "runtime"],
            "sensitive_areas": [i.file for i in agent1_out.ast_insights[:10]],
        })
        import inspect as _insp
        if _insp.iscoroutinefunction(_a1_emit_fn):
            await _a1_emit_fn("A1", "info", {
                "message": "Repository intelligence gathered.",
                "payload": summary_data,
            })
        else:
            _a1_emit_fn("A1", "info", {
                "message": "Repository intelligence gathered.",
                "payload": summary_data,
            })

    source_root = find_actual_source_root(repo_path)

    audit_log.append(_audit_entry("agent1", f"Agent 1 complete — found {len(agent1_out.tech_stack)} stack items"))
    await _emit(state, "A1",
                f"Agent 1 ✓ — {len(agent1_out.tech_stack)} stack items, "
                f"{len(agent1_out.cve_matches)} CVEs, "
                f"{len(dynamic_probes)} dynamic probes, "
                f"{len(agent1_out.ast_insights)} patterns, "
                f"{len(entry_points)} entry points")

    return {
        "framework": agent1_out.framework,
        "framework_version": agent1_out.framework_version,
        "routes": routes,
        "dependency_info": agent1_out.packages,
        "cve_advisories": [c.model_dump() for c in agent1_out.cve_matches],
        "dynamic_probes": [p.model_dump() if hasattr(p, "model_dump") else p for p in dynamic_probes],
        "entry_points": entry_points,
        "source_root": os.path.relpath(source_root, repo_path),
        "detected_stack": tech_stack_dicts,
        "file_manifest": agent1_out.file_manifest,
        "repo_summary": repo_summary_dict,
        "ast_insights": [i.model_dump() for i in agent1_out.ast_insights],
        "stack_fingerprint": agent1_out.stack_fingerprint,
        "languages": agent1_out.languages,
        "agent1_output": agent1_out,
        "audit_log": audit_log,
    }


# ─────────────────────────────────────────────────────────────
# Node 3: Vulnerability Analyst (A2)
# ─────────────────────────────────────────────────────────────

async def vulnerability_analyst_node(state: SecurityState) -> dict:
    """A2: Static analysis + hypothesis generation."""
    logger.info("[LangGraph] vulnerability_analyst_node started")
    from backend.agents.agent2_vuln_analyst import Agent2VulnAnalyst
    from backend.services.gate.triage_store import triage_store

    audit_log = list(state.get("audit_log", []))
    audit_log.append(_audit_entry("Agent 2 started"))
    await _emit(state, "A2", "Running static analysis + hypothesis generation…")

    agent = Agent2VulnAnalyst()
    agent1_output = state["agent1_output"]
    repo_path = state["repository_path"]
    repo_summary = state.get("repo_summary")

    async def _a2_emit(ac, et, p):
        await _emit(state, ac, p.get("message", ""),
                     detail=p.get("detail", ""), type=et,
                     payload=p.get("payload"))

    agent2_out = await agent.analyze(
        state["scan_id"],
        agent1_output,
        repo_path,
        repo_summary=repo_summary,
        emit=_a2_emit,
    )

    hypotheses_dicts = [h.model_dump() for h in agent2_out.hypotheses]
    static_findings_dicts = [f.model_dump() for f in agent2_out.static_findings]

    # Emit findings to UI
    _a2_emit_fn = EmitterRegistry.get(state["scan_id"])
    if _a2_emit_fn:
        for h in agent2_out.hypotheses:
            import inspect as _insp2
            _payload = {
                "message": f"Hypothesis: {h.hypothesis[:100]}…",
                "detail": f"Severity: {h.severity.value.upper()} | {h.attack_surface}",
                "payload": h.model_dump(),
            }
            if _insp2.iscoroutinefunction(_a2_emit_fn):
                await _a2_emit_fn("agent2", "finding", _payload)
            else:
                _a2_emit_fn("agent2", "finding", _payload)

    # Pre-populate Triage Store before the human_gate interrupt
    if hypotheses_dicts:
        triage_store.init_scan(state["scan_id"], hypotheses_dicts)
        await _emit(state, "GATE", f"AWAITING HUMAN REVIEW: {len(hypotheses_dicts)} FINDINGS PENDING", type="info")

    audit_log.append(_audit_entry(f"Agent 2 complete — generated {len(agent2_out.hypotheses)} hypotheses"))
    
    tools_summary = ", ".join([f"{t}: {sum(1 for f in agent2_out.static_findings if f.tool == t)}" for t in ("semgrep", "bandit", "codeql")])
    
    await _emit(state, "A2",
                f"Agent 2 ✓ — {len(agent2_out.hypotheses)} hypotheses from "
                f"{len(agent2_out.static_findings)} static findings [{tools_summary}] "
                f"({agent2_out.analysis_duration_seconds:.1f}s)")

    return {
        "scan_results": hypotheses_dicts,
        "vulnerabilities": static_findings_dicts,
        "agent2_output": agent2_out,
        "audit_log": audit_log,
    }


# ─────────────────────────────────────────────────────────────
# Node 4: Human Triage Gate
# ─────────────────────────────────────────────────────────────

async def human_gate_node(state: SecurityState) -> dict:
    """
    GATE: Emit triage-ready event, then use LangGraph interrupt() to pause.

    The graph is compiled with interrupt_before=["human_gate"],
    so execution pauses *before* this node runs.

    When the user submits all triage decisions and hits "Begin Exploit Phase",
    the FastAPI endpoint resumes the graph. At that point this node runs,
    reads decisions from TriageStore, and populates approved_findings.
    """
    logger.info("[LangGraph] human_gate_node started")
    from backend.services.gate.triage_store import triage_store

    scan_id = state["scan_id"]
    agent2_output = state.get("agent2_output")
    hypotheses = agent2_output.hypotheses if agent2_output else []
    # Read existing from store (initialized by Agent 2)
    findings = triage_store.get_all(scan_id)
    audit_log = list(state.get("audit_log", []))

    if not findings:
        logger.info("[TRIAGE GATE] No findings to triage — auto-completing.")
        await _emit(state, "GATE", "No vulnerabilities found to triage", type="triage_complete")
        audit_log.append(_audit_entry("No findings to triage — skipping gate"))
        return {
            "approved_findings": [],
            "triage_complete": True,
            "audit_log": audit_log,
        }

    await _emit(state, "GATE", f"{len(findings)} finding(s) require your review", type="triage_ready")
    audit_log.append(_audit_entry("Triage gate reached", note=f"{len(findings)} findings"))

    # ── Block until user completes triage ──
    # The pipeline uses triage_store's asyncio.Event for blocking.
    # The FastAPI POST /scan/{id}/triage/complete calls triage_store.mark_completed()
    # which sets the event and unblocks this await.
    logger.info("[TRIAGE GATE] Scan %s waiting for human decisions...", scan_id)
    try:
        await triage_store.wait_for_completion(scan_id, timeout=3600.0)
    except Exception as e:
        logger.error("[TRIAGE GATE] Wait failed for %s: %s", scan_id, e)
        raise

    # Read decisions
    all_decisions = triage_store.get_all(scan_id)
    approved = [f for f in all_decisions if f.get("decision") == "approve"]

    logger.info("[TRIAGE GATE] Unblocked for %s. Total: %d, Approved: %d",
                scan_id, len(all_decisions), len(approved))
    await _emit(state, "GATE", f"Triage complete — {len(approved)} approved", type="triage_complete")

    if not approved:
        await _emit(state, "GATE", "No findings approved — skipping exploit phase.")
        audit_log.append(_audit_entry("Triage complete — no findings approved"))
        return {
            "approved_findings": [],
            "triage_complete": True,
            "audit_log": audit_log,
        }

    # Map back to VulnHypothesis Pydantic models for downstream agents
    hyp_map = {h.hypothesis_id: h for h in hypotheses}
    approved_models = []
    for f in approved:
        fid = f.get("hypothesis_id") or f.get("id")
        if fid in hyp_map:
            approved_models.append(hyp_map[fid])
        else:
            logger.warning("[TRIAGE GATE] Could not map approved finding %s", fid)

    audit_log.append(_audit_entry(f"Triage complete — {len(approved_models)} approved"))

    return {
        "approved_findings": approved_models,
        "triage_complete": True,
        "audit_log": audit_log,
        "loop_count": 0,  # Initialize loop count for exploit phase
    }


# ─────────────────────────────────────────────────────────────
# Node: Exploit Planner (A3)
# ─────────────────────────────────────────────────────────────

async def strategy_planner_node(state: SecurityState) -> dict:
    """A3: Generate exploit plans based on approved findings and memory."""
    logger.info("[LangGraph] strategy_planner_node started")
    from backend.agents.agent3_strategy_planner import Agent3StrategyPlanner
    from backend.services.guardrails.safe_call import safe_agent_call_async
    from backend.models.agent_outputs import Agent3Output, VulnHypothesis
    from backend.services.memory.attack_memory import SQLiteAttackMemory

    audit_log = list(state.get("audit_log", []))
    loop_iter = state.get("loop_count", 0) + 1
    
    audit_log.append(_audit_entry(f"Agent 3 started (loop {loop_iter})"))
    await _emit(state, "A3", f"Agent 3: Planning exploits (iteration {loop_iter})…")

    # Initialize memory store
    memory = SQLiteAttackMemory()
    agent = Agent3StrategyPlanner(memory=memory)

    # Convert dict findings back to VulnHypothesis models for the agent
    approved_dicts = state.get("approved_findings", [])
    approved_models = [VulnHypothesis.model_validate(d) for d in approved_dicts]
    
    agent3_out = await safe_agent_call_async(
        agent.plan, Agent3Output, "agent3",
        state["scan_id"],
        approved_models,
        loop_iteration=loop_iter,
        emit=EmitterRegistry.get(state["scan_id"]),
    )

    plans_dicts = [p.model_dump() for p in agent3_out.plans]
    
    audit_log.append(_audit_entry(f"Agent 3 complete — generated {len(plans_dicts)} plans"))
    await _emit(state, "A3", f"Agent 3 ✓ — {len(plans_dicts)} exploit plans generated")

    return {
        "exploit_plans": plans_dicts,
        "agent3_output": agent3_out,
        "audit_log": audit_log,
        "planner_decision": "exploit" if plans_dicts else "complete",
    }


# ─────────────────────────────────────────────────────────────
# Node: Exploit Runner (A4)
# ─────────────────────────────────────────────────────────────

async def executor_evaluator_node(state: SecurityState) -> dict:
    """A4: Execute exploit plans and evaluate results."""
    logger.info("[LangGraph] executor_evaluator_node started")
    from backend.agents.agent4_executor_evaluator import Agent4ExecutorEvaluator
    from backend.services.guardrails.safe_call import safe_agent_call_async
    from backend.models.agent_outputs import Agent4Output, Agent3Output
    from backend.services.memory.attack_memory import SQLiteAttackMemory

    audit_log = list(state.get("audit_log", []))
    loop_iter = state.get("loop_count", 0) + 1 
    
    audit_log.append(_audit_entry(f"Agent 4 started (loop {loop_iter})"))
    await _emit(state, "A4", f"Agent 4: Executing exploit plans…")

    memory = SQLiteAttackMemory()
    agent = Agent4ExecutorEvaluator(memory=memory)
    
    # Needs Agent1 output for route resolution
    agent1_out = state.get("agent1_output")
    routes = agent1_out.routes if agent1_out else []

    # Agent 4 execute expects Agent3Output model
    agent3_out_model = state.get("agent3_output")

    agent4_out = await safe_agent_call_async(
        agent.execute, Agent4Output, "agent4",
        state["scan_id"],
        agent3_out_model,
        routes=routes,
        emit_fn=EmitterRegistry.get(state["scan_id"]),
    )

    attempt_dicts = [a.model_dump() for a in agent4_out.attempts]
    exploit_confirmed = len(agent4_out.successful_exploits) > 0

    if exploit_confirmed:
        await _emit(state, "A4", "EXPLOT SUCCESS! Access confirmed.", type="success")
        audit_log.append(_audit_entry("Agent 4 SUCCESS — exploit confirmed"))
    else:
        audit_log.append(_audit_entry("Agent 4 complete — no successful exploits"))

    return {
        "validation_results": attempt_dicts,
        "exploit_confirmed": exploit_confirmed,
        "should_retry": agent4_out.should_retry,
        "agent4_output": agent4_out,
        "loop_count": loop_iter,
        "audit_log": audit_log,
    }


# ─────────────────────────────────────────────────────────────
# Node 5: Patcher (A5)
# ─────────────────────────────────────────────────────────────

async def patch_generator_node(state: SecurityState) -> dict:
    """A5: Patch generation on approved findings."""
    logger.info("[LangGraph] patch_generator_node started")
    from backend.agents.agent5_patch_generator import Agent5PatchGenerator
    from backend.services.guardrails.safe_call import safe_agent_call_async
    from backend.models.agent_outputs import Agent5Output

    audit_log = list(state.get("audit_log", []))
    audit_log.append(_audit_entry("Agent 5 started patch generation"))
    await _emit(state, "A5", "Agent 5: Generating patches with break-risk analysis…")

    async def a5_emit_wrapper(scan_id_arg, payload):
        _a5_emit = EmitterRegistry.get(state["scan_id"])
        if _a5_emit:
            import inspect as _insp5
            if _insp5.iscoroutinefunction(_a5_emit):
                await _a5_emit("A5", payload.get("type", "info"), payload)
            else:
                _a5_emit("A5", payload.get("type", "info"), payload)

    agent = Agent5PatchGenerator(emit_fn=a5_emit_wrapper)

    approved = state.get("approved_findings", [])
    # If approved_findings are dicts (from state), we may need to pass as-is
    # Agent 5 expects VulnHypothesis models or plain dicts - it handles both

    agent5_out = await safe_agent_call_async(
        agent.generate, Agent5Output, "agent5",
        state["scan_id"],
        approved,
        exploit_results=state.get("validation_results"),
        repo_path=state["repository_path"],
        agent2_results=state.get("agent2_output"),
    )

    # Build structured diff objects for each patch
    patches_dicts = []
    for p in agent5_out.patches:
        pd = p.model_dump()
        raw_diff = pd.get("unified_diff", "") or ""
        # Determine if it's a real unified diff or prose
        is_unified = any(raw_diff.lstrip().startswith(m) for m in ("---", "@@", "diff --git"))
        pd["diff"] = {
            "raw": raw_diff if is_unified else None,
            "format": "unified" if is_unified else "prose",
            "description": pd.get("explanation", ""),
        }
        patches_dicts.append(pd)

    audit_log.append(_audit_entry(f"Agent 5 complete — {len(agent5_out.patches)} patches"))
    await _emit(state, "A5",
                f"Agent 5 ✓ — {len(agent5_out.patches)} patches "
                f"(overall risk: {agent5_out.overall_break_risk.value})")

    return {
        "generated_patches": patches_dicts,
        "overall_risk": agent5_out.overall_break_risk.value,
        "agent5_output": agent5_out,
        "audit_log": audit_log,
    }


# ─────────────────────────────────────────────────────────────
# Node 6: Audit (A6)
# ─────────────────────────────────────────────────────────────

async def runtime_validator_node(state: SecurityState) -> dict:
    """A6: Runtime validation + final audit report generation."""
    logger.info("[LangGraph] runtime_validator_node started")
    from datetime import datetime, timezone as tz

    audit_log = list(state.get("audit_log", []))
    audit_log.append(_audit_entry("Agent 6 started validation"))
    await _emit(state, "A6", "Running final validation + generating audit report…")

    scan_id = state["scan_id"]
    agent1_output = state.get("agent1_output")
    agent2_output = state.get("agent2_output")
    agent5_output = state.get("agent5_output")

    # A6 requires agent outputs — if we skipped patcher, create minimal output
    risk_score = 0.0
    audit_report: dict = {}

    if agent1_output and agent2_output:
        try:
            from backend.agents.agent6_runtime_validator import Agent6RuntimeValidator
            from backend.services.memory.attack_memory import create_memory_store
            from backend.services.memory.scan_history import ScanHistory
            from backend.agents.agent5_patch_generator import Agent5PatchGenerator
            from backend.services.guardrails.safe_call import safe_agent_call_async
            from backend.models.agent_outputs import Agent6Output

            memory = create_memory_store(os.getenv("MEMORY_BACKEND", "sqlite"))
            history = ScanHistory()
            agent = Agent6RuntimeValidator(memory=memory, scan_history=history)
            a5_instance = Agent5PatchGenerator()

            agent6_out = await safe_agent_call_async(
                agent.validate, Agent6Output, "agent6",
                scan_id=scan_id,
                repo_path=state["repository_path"],
                agent1_output=agent1_output,
                agent2_output=agent2_output,
                agent3_output=None,
                agent4_output=None,
                agent5_output=agent5_output,
                dismissed_findings=None,
                dynamic_probes=state.get("dynamic_probes", []),
                secrets_redacted_count=state.get("secrets_redacted", 0),
                emit_fn=EmitterRegistry.get(scan_id),
                agent5_instance=a5_instance,
            )

            risk_score = agent6_out.overall_risk_score
            audit_report = agent6_out.model_dump()

            audit_log.append(_audit_entry(f"Agent 6 complete — risk score: {risk_score}/10"))
            await _emit(state, "A6", f"Agent 6 ✓ — risk score: {risk_score}/10")

        except Exception as e:
            logger.error("Agent 6 failed: %s\n%s", e, traceback.format_exc())
            await _emit(state, "A6", f"Agent 6 error: {e}", type="warn")
            audit_report = {"error": str(e)}
    else:
        # Minimal report when pipeline skipped most phases
        audit_report = {
            "scan_id": scan_id,
            "status": "no_findings_approved",
            "risk_score": 0.0,
            "executive_summary": "No findings were approved during triage. No exploit or patch phase was executed.",
        }
        await _emit(state, "A6", "Audit skipped — no findings to validate")

    # ── Build final report ────────────────────────────────────
    approved = state.get("approved_findings", [])
    hypotheses = state.get("scan_results", [])
    patches = state.get("generated_patches", [])
    validation_results = state.get("validation_results", [])

    final_report = {
        "scan_id": scan_id,
        "repo": state.get("repo_url", "unknown"),
        "status": "complete_patched" if patches else (
            "no_findings_approved" if not approved else "complete"
        ),
        "all_hypotheses": hypotheses,
        "approved_findings": [
            f.model_dump() if hasattr(f, "model_dump") else f
            for f in approved
        ],
        "patches": patches,
        "validation_results": validation_results,
        "overall_risk": state.get("overall_risk", ""),
        "risk_score": risk_score,
        "final_report": audit_report,
        "redacted_secrets_count": state.get("secrets_redacted", 0),
        "started_at": "",
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "audit_log": audit_log,
    }

    # Save to scan history
    try:
        from backend.services.memory.scan_history import scan_history as _scan_history
        repo_fingerprint = state.get("repo_fingerprint", scan_id)
        _scan_history.save_scan(repo_fingerprint, final_report)
    except Exception as e:
        logger.warning("Failed to save scan history: %s", e)

    # Emit done event
    emit_fn = EmitterRegistry.get(scan_id)
    if emit_fn:
        await _emit(state, "System", f"Scan complete — status: {final_report.get('status', 'complete')}", type="done")
        import inspect
        if inspect.iscoroutinefunction(emit_fn):
            await emit_fn("System", "done", final_report)
        else:
            emit_fn("System", "done", final_report)


    audit_log.append(_audit_entry(f"Scan complete — status: {final_report['status']}"))

    return {
        "risk_score": risk_score,
        "final_report": audit_report,
        "scan_status": "complete",
        "agent6_output": audit_report,
        "audit_log": audit_log,
    }
