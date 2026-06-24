"""
API Server - FastAPI backend for NULLBREACH
Provides REST endpoints and SSE for real-time agent events.
"""

from __future__ import annotations

import asyncio
import os

# Fix for LangGraph MsgPack deserialization warnings
os.environ["LANGGRAPH_ALLOWED_MSGPACK_MODULES"] = "backend.models.agent_outputs"

import json
import logging
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from contextlib import asynccontextmanager
from typing import Any, Optional

import uvicorn
from dotenv import load_dotenv
from fastapi import APIRouter, BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel


sys.path.insert(0, str(Path(__file__).parent.parent))

from backend.orchestrator.pipeline import build_pipeline, create_initial_state
from backend.orchestrator.scan_state import SecurityState
from backend.orchestrator.emitter import EmitterRegistry

from backend.services.memory.scan_history import ScanHistory, HISTORY_DIR
from backend.services.preflight.secret_scrubber import scrub_directory, reset_redaction_log
from backend.services.preflight.validator import validate_repo
from backend.models.agent_outputs import PreflightConfig

load_dotenv()
logger = logging.getLogger(__name__)

from backend.services.gate.triage_store import triage_store

async def run_agent2_reeval(scan_id: str, finding_id: str, user_context: str):
    """Run Agent 2 re-evaluation synchronously for triage context submission."""
    from backend.agents.agent2_vuln_analyst import Agent2VulnAnalyst
    from backend.models.agent_outputs import VulnHypothesis, ConfidenceScore, Severity
    
    findings = triage_store.get_all(scan_id)
    finding = next((f for f in findings if f["id"] == finding_id), None)
    if not finding:
        return {"error": "finding not found"}
        
    agent = Agent2VulnAnalyst()
    hyp = VulnHypothesis(
        hypothesis_id=finding["id"],
        hypothesis=finding["detail"]["hypothesis"],
        reason=finding["detail"]["reason"],
        attack_surface=finding["detail"]["attack_surface"],
        confidence=ConfidenceScore(**finding["confidence"]),
        why_not_vulnerable=finding["detail"]["why_not_vulnerable"],
        severity=Severity(finding["severity"]),
        exploitability_notes=finding["detail"]["exploitability_notes"]
    )
    
    return agent.reevaluate(hyp, user_context)

# LangGraph state tracking
active_graphs: dict[str, Any] = {}
active_states: dict[str, SecurityState] = {}


# ── Lifespan Handler for Startup/Shutdown ──
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup logic
    try:
        from backend.services.graph.schema import init_schema, get_conn
        init_schema(get_conn())
        logger.info("GraphRAG schema initialized successfully")
    except Exception as e:
        logger.error(f"Failed to initialize GraphRAG schema: {e}")
    
    yield
    
    # Shutdown logic (if any)
    logger.info("Shutting down NULLBREACH...")


app = FastAPI(
    title="NULLBREACH API",
    version="0.2.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

router = APIRouter()

event_queues: dict[str, asyncio.Queue] = {}
event_history: dict[str, list[dict]] = {}
scan_reports: dict[str, dict] = {}
scan_progress: dict[str, dict] = {}


class ScanRequest(BaseModel):
    repo_path: str
    max_loops: int = 5
    sandbox: bool = False


class FindingUpdate(BaseModel):
    status: str
    context: Optional[str] = None


def emit_event(scan_id: str, event_type: str, data: dict):
    """Add an event to the scan's event queue and history."""
    if scan_id not in event_history:
        event_history[scan_id] = []
    
    event = {"type": event_type, "data": data}
    event_history[scan_id].append(event)

    if scan_id in event_queues:
        try:
            event_queues[scan_id].put_nowait(event)
        except asyncio.QueueFull:
            pass


async def event_stream(scan_id: str):
    """Generator for SSE events with replay of history."""
    if scan_id not in event_queues:
        event_queues[scan_id] = asyncio.Queue(maxsize=100)

    q = event_queues[scan_id]

    # Replay history
    if scan_id in event_history:
        for event in event_history[scan_id]:
            yield f"data: {json.dumps(event)}\n\n"

    try:
        while True:
            try:
                event = await asyncio.wait_for(q.get(), timeout=30)
                yield f"data: {json.dumps(event)}\n\n"
            except asyncio.TimeoutError:
                yield f"data: {json.dumps({'type': 'heartbeat'})}\n\n"
    except asyncio.CancelledError:
        pass
    finally:
        if scan_id in event_queues:
            del event_queues[scan_id]


async def run_scan(scan_id: str, repo_path: str, repo_url: str, max_loops: int):
    """Run the scan in background using LangGraph with MemorySaver checkpointer."""
    from backend.services.memory.scan_history import scan_history
    import traceback

    try:
        emit_event(scan_id, "agent_event", {
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "agent": "System",
            "agentCode": "PF",
            "type": "info",
            "message": "Initializing scan...",
            "detail": f"Target: {repo_url or repo_path}"
        })

        async def emit_wrapper(agent_code: str, type: str, payload: dict):
            # Special handling for 'done' type to bridge with frontend
            if type == "done":
                emit_event(scan_id, "scan_completed", payload)
            
            emit_event(scan_id, "agent_event", {
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "agent": agent_code,
                "agentCode": agent_code,
                "type": type,
                "message": payload.get("message", ""),
                "detail": payload.get("detail", ""),
                "payload": payload.get("payload") or (payload if type != "done" else None)
            })

        # Part of the migration: use build_scan_graph instead of build_pipeline
        graph = build_pipeline()
        active_graphs[scan_id] = graph
        
        initial_state = create_initial_state(
            scan_id=scan_id,
            repo_path=repo_path,
            repo_url=repo_url,
            emit_fn=emit_wrapper,
            max_loops=max_loops
        )
        active_states[scan_id] = initial_state

        scan_progress[scan_id].update({
            "phase": "pipeline",
            "status": "running",
            "findings": []
        })

        # LangGraph invoke - this will run until the first interrupt (human_gate)
        config = {"configurable": {"thread_id": scan_id}}
        
        # We wrap in a loop to handle potential multiple interrupts if the graph were to have more
        # though CURRENTLY it only has one at human_gate.
        current_state = await graph.ainvoke(initial_state, config=config)
        active_states[scan_id] = current_state

        # Check if the graph is suspended at human_gate
        snapshot = await graph.aget_state(config)
        if snapshot.next:
            # Graph is paused at human_gate (interrupt_before)
            scan_progress[scan_id].update({"status": "awaiting_triage", "phase": "gate"})
            return # Background task ends here; resume is triggered by /triage/complete

        # If it reached here without returning, it completed (or crashed)
        await _finalize_scan(scan_id, repo_url, repo_path, current_state)

    except Exception as e:
        await _handle_scan_error(scan_id, e)

async def _finalize_scan(scan_id: str, repo_url: str, repo_path: str, final_state: SecurityState):
    """Common logic for finalizing scan results after graph completion."""
    from backend.services.memory.scan_history import scan_history
    
    # Update progress dict for frontend polling
    scan_progress[scan_id].update({
        "status": "completed",
        "phase": "done",
        "findings": final_state.get("scan_results", []),
        "approved_findings": final_state.get("approved_findings", []),
        "attack_attempts": final_state.get("validation_results", []),
        "patch_result": final_state.get("agent5_output"),
        "agent6_output": final_state.get("agent6_output"),
        "audit_log": final_state.get("audit_log", []),
    })

    # Build report dict for persistence
    report = {
        "scan_id": scan_id,
        "repo": repo_url or repo_path,
        "status": "completed",
        "timestamp": datetime.now().isoformat(),
        "findings": scan_progress[scan_id]["findings"],
        "approved_findings": scan_progress[scan_id]["approved_findings"],
        "attack_attempts": scan_progress[scan_id]["attack_attempts"],
        "patch": scan_progress[scan_id]["patch_result"],
        "regression": scan_progress[scan_id]["agent6_output"],
        "audit_log": final_state.get("audit_log", []),
        "secrets_redacted_count": final_state.get("secrets_redacted", 0),
    }

    scan_reports[scan_id] = {
        "status": "complete",
        "scan_id": scan_id,
        "report": report,
        "completed_at": datetime.now(timezone.utc).isoformat(),
    }
    
    fingerprint = repo_url or repo_path
    scan_history.save_scan(fingerprint, report)
    
    # Cleanup emitter
    EmitterRegistry.unregister(scan_id)


async def _handle_scan_error(scan_id: str, e: Exception):
    """Common error handling for scan failures."""
    import traceback
    error_detail = traceback.format_exc()
    logger.error(f"Scan {scan_id} crashed:\n{error_detail}")

    emit_event(scan_id, "agent_event", {
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "agent": "System",
        "agentCode": "SYSTEM",
        "type": "warn",
        "message": f"Pipeline error: {type(e).__name__}: {str(e)[:200]}",
        "detail": error_detail[:1000],
        "payload": {"error": str(e), "traceback": error_detail},
    })

    emit_event(scan_id, "scan_completed", {
        "scan_id": scan_id,
        "status": "failed",
        "message": "Scan failed — see error above",
        "payload": {"status": "failed", "error": str(e)},
    })
    EmitterRegistry.unregister(scan_id)



@router.post("/scan")
async def create_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Start a new scan."""
    scan_id = str(uuid.uuid4())

    event_queues[scan_id] = asyncio.Queue(maxsize=100)
    scan_progress[scan_id] = {"status": "starting"}

    repo_url = request.repo_path # derive url if needed
    background_tasks.add_task(run_scan, scan_id, request.repo_path, repo_url, request.max_loops)

    return {"scan_id": scan_id, "status": "started"}


@router.get("/scan/{scan_id}")
async def get_scan_status(scan_id: str):
    """Get scan status and progress."""
    if scan_id not in scan_progress:
        history = ScanHistory()
        scan = history.get_scan(scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        return {
            "scan_id": scan_id,
            "status": scan.status,
            "repo_path": scan.repo_path,
        }

    return {
        "scan_id": scan_id,
        "status": scan_progress[scan_id].get("status", "unknown"),
        "phase": scan_progress[scan_id].get("phase"),
        "current_agent": scan_progress[scan_id].get("current_agent"),
    }


@router.get("/scan/{scan_id}/events")
async def scan_events(scan_id: str):
    """Server-Sent Events stream for scan events."""
    if scan_id not in scan_progress:
        raise HTTPException(status_code=404, detail="Scan not found")

    return StreamingResponse(event_stream(scan_id), media_type="text/event-stream")


@router.get("/scans")
async def list_scans(limit: int = 20):
    """List all scans."""
    history = ScanHistory()
    scans = history.list_scans(limit=limit)

    return {
        "scans": [
            {
                "scan_id": s.scan_id,
                "status": s.status,
                "repo_path": s.repo_path,
                "vulns_found": s.vulns_found,
                "vulns_fixed": s.vulns_fixed,
                "exploits_successful": s.exploits_successful,
            }
            for s in scans
        ]
    }


@router.get("/scan/{scan_id}/findings")
async def get_findings(scan_id: str):
    """Get findings for a scan."""
    if scan_id not in scan_progress:
        history = ScanHistory()
        scan = history.get_scan(scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        return {"findings": [], "status": scan.status}

    progress = scan_progress[scan_id]
    return {
        "findings": progress.get("findings", []),
        "status": progress.get("status", "unknown"),
    }


@router.post("/scan/{scan_id}/triage/complete")
async def finish_triage(scan_id: str, request: Request, background_tasks: BackgroundTasks):
    """
    Frontend calls this when clicking 'Begin Exploit Phase'.
    Resumes the LangGraph from checkpoint.
    """
    payload = await request.json()
    user_instructions = payload.get("user_instructions")

    if scan_id not in active_graphs:
        raise HTTPException(status_code=404, detail="Active graph not found for scan")

    triage_store.mark_completed(scan_id)
    
    # Resume graph in background
    async def resume_graph():
        try:
            graph = active_graphs[scan_id]
            config = {"configurable": {"thread_id": scan_id}}
            
            if user_instructions:
                await graph.update_state(config, {"user_instructions": user_instructions})

            # Resume by calling ainvoke with None as input
            final_state = await graph.ainvoke(None, config=config)
            active_states[scan_id] = final_state

            
            # Finalize results
            repo_url = final_state.get("repo_url", "")
            repo_path = final_state.get("repo_path", "")
            await _finalize_scan(scan_id, repo_url, repo_path, final_state)
        except Exception as e:
            await _handle_scan_error(scan_id, e)

    background_tasks.add_task(resume_graph)
    return {"status": "resuming"}

@router.get("/scan/{scan_id}/triage")
async def get_triage_findings(scan_id: str):
    """Frontend polls/calls this to get current triage state."""
    findings = triage_store.get_all(scan_id)
    if not findings:
        return {"status": "not_ready", "findings": []}
    pending = [f for f in findings if f["decision"] is None]
    return {
        "status": "awaiting" if pending else "complete",
        "findings": findings,
        "pending_count": len(pending),
        "total_count": len(findings),
    }

@router.post("/scan/{scan_id}/triage/{finding_id}")
async def submit_triage_decision(scan_id: str, finding_id: str, payload: dict):
    """
    Frontend calls this for each finding decision.
    payload: {"decision": "approve" | "dismiss" | "context", "context": "optional string"}
    """
    decision = payload.get("decision")
    context = payload.get("context")

    if decision not in ("approve", "dismiss", "context"):
        raise HTTPException(status_code=400, detail="decision must be approve, dismiss, or context")

    if decision == "context":
        if not context or not context.strip():
            raise HTTPException(status_code=400, detail="context string required when decision is context")

        reeval = await run_agent2_reeval(scan_id, finding_id, context)
        triage_store.set_reevaluation(scan_id, finding_id, reeval)

        emit_event(scan_id, "agent_event", {
            "type": "reeval_result",
            "agentCode": "A2",
            "message": "A2 re-evaluation complete",
            "payload": {
                "finding_id": finding_id,
                "reeval": reeval,
            }
        })
        return {"reeval": reeval, "next": "submit_final_decision"}

    try:
        triage_store.set_decision(scan_id, finding_id, decision, context)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))

    emit_event(scan_id, "agent_event", {
        "type": "triage_decision",
        "agentCode": "GATE",
        "message": f"Finding {finding_id[:8]}: {decision}",
        "payload": {"finding_id": finding_id, "decision": decision}
    })

    return {"status": "ok", "finding_id": finding_id, "decision": decision}

@router.get("/scan/{scan_id}/patch")
async def get_patch(scan_id: str):
    """Get pending patch for approval."""
    patch = triage_store.get_patch(scan_id)
    if not patch:
        return {"status": "not_ready"}
    return {
        "status": "awaiting" if patch["decision"] is None else "complete",
        "patch": patch["patch"],
        "decision": patch["decision"]
    }

@router.post("/scan/{scan_id}/approve-patch")
async def approve_patch(scan_id: str, payload: dict):
    """
    Frontend calls this to approve or reject a patch.
    payload: {"approved": bool, "note": "optional string"}
    """
    approved = payload.get("approved", False)
    note = payload.get("note", "")

    # Audit log entry before action (simulation)
    logger.info(f"AUDIT: User { 'APPROVED' if approved else 'REJECTED' } patch for scan {scan_id}. Note: {note}")
    
    try:
        triage_store.set_patch_decision(scan_id, approved, note)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))

    return {"status": "ok", "approved": approved}

@router.post("/scan/{scan_id}/finding/{finding_id}")
async def update_finding(scan_id: str, finding_id: str, update: FindingUpdate):
    """Update finding status (approve/dismiss)."""
    return await submit_triage_decision(scan_id, finding_id, {"decision": update.status, "context": update.context})


@router.get("/scan/{scan_id}/report")
async def get_report(scan_id: str):
    """Get the stored final report for a scan."""
    def _format(report: dict) -> dict:
        findings = report.get("findings", []) or []
        if isinstance(findings, str):
            findings = []

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            if isinstance(f, dict):
                sev = (f.get("severity") or "medium").lower()
                if sev in severity_counts:
                    severity_counts[sev] += 1

        regression = report.get("regression", {}) if isinstance(report.get("regression"), dict) else {}

        return {
            "summary": {
                **severity_counts,
                "redacted_count": report.get("secrets_redacted_count", 0),
                "risk_score": regression.get("overall_risk_score", 0),
            },
            "findings": findings,
            "approved_findings": report.get("approved_findings", []),
            "patch": report.get("patch"),
            "audit_log": report.get("audit_log", []),
            "probe_results": regression.get("probe_results", []),
            "raw": report,
        }

    report = scan_reports.get(scan_id)
    if report:
        return {"status": "complete", "scan_id": scan_id, "report": _format(report.get("report", {}))}

    if scan_id not in scan_progress:
        history = ScanHistory()
        scan_record = history.get_scan(scan_id)
        if not scan_record:
            raise HTTPException(status_code=404, detail="Scan not found")
        
        # We need the full report data from the JSON file
        repo_fingerprint = scan_record.repo_path
        data = history.get_last_scan(repo_fingerprint)
        if not data or data.get("scan_id") != scan_id:
            # Fallback to listing files if fingerprint lookup didn't match scan_id
            for f in HISTORY_DIR.glob("scan_*.json"):
                try:
                    d = json.loads(f.read_text())
                    if d.get("scan_id") == scan_id:
                        data = d
                        break
                except: continue
        
        if not data:
            raise HTTPException(status_code=404, detail="Full scan report not found in history")

        findings = data.get("findings", [])
        # Fix for old history files with string-serialized findings
        if isinstance(findings, str) and findings.startswith("scan_id="):
            findings = [] # Cannot easily parse the string repr back to list of dicts here
            
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            if isinstance(f, dict):
                sev = f.get("severity", "medium").lower()
                if sev in severity_counts:
                    severity_counts[sev] += 1

        return {"status": "complete", "scan_id": scan_id, "report": _format(data)}

    progress = scan_progress[scan_id]
    findings = progress.get("findings", [])
    
    # If findings are still strings, try to parse them (happens with history fallback)
    if isinstance(findings, str):
        try:
            # Check if it's a serialized Pydantic-like string or JSON
            if findings.startswith("scan_id="):
                # This is likely the string representation of an object, we should have fixed this in save_scan
                # but for existing history files, we might need a regex or just return empty
                findings = []
            else:
                findings = json.loads(findings)
        except:
            findings = []

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = f.get("severity", "medium").lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
            
    if progress.get("status") != "completed":
        return {"status": "not_ready", "scan_id": scan_id, "message": "Report not generated yet or scan still running"}

    # Completed but not in scan_reports (older sessions) — format from progress
    fallback_report = {
        "scan_id": scan_id,
        "repo": progress.get("repo_path", ""),
        "status": "completed",
        "timestamp": datetime.now().isoformat(),
        "findings": findings,
        "approved_findings": progress.get("approved_findings", []),
        "patch": progress.get("patch_result"),
        "regression": progress.get("agent6_output"),
        "audit_log": progress.get("audit_log", []),
        "secrets_redacted_count": progress.get("secrets_redacted_count", 0),
    }
    return {"status": "complete", "scan_id": scan_id, "report": _format(fallback_report)}


@router.get("/scan/{scan_id}/summary")
async def get_scan_summary(scan_id: str):
    """
    Post-scan summary report — assembled from existing scan state.
    Includes structured diffs, LLM narrative, and recommendations.
    """
    import re as _re
    import traceback as _tb

    # ── Locate scan data ─────────────────────────────────────
    progress = scan_progress.get(scan_id)
    report_entry = scan_reports.get(scan_id)

    if not progress and not report_entry:
        raise HTTPException(status_code=404, detail="Scan not found")

    if progress and progress.get("status") != "completed":
        return JSONResponse(
            status_code=202,
            content={"status": "not_ready", "message": "Scan still running"},
        )

    # Pull data from progress dict first, fall back to report
    report_data = (report_entry or {}).get("report", {})

    # ── Helpers ───────────────────────────────────────────────
    def _parse_unified_diff(raw_diff: str) -> dict:
        """Parse a unified diff string into structured hunks."""
        hunks = []
        files_changed = []
        current_file = None
        before_lines = []
        after_lines = []
        line_start = 0
        context_name = ""

        for line in raw_diff.splitlines():
            # File header
            if line.startswith("+++ ") or line.startswith("--- "):
                fpath = line[4:].strip()
                # Strip a/ b/ prefixes
                for prefix in ("a/", "b/"):
                    if fpath.startswith(prefix):
                        fpath = fpath[len(prefix):]
                if fpath and fpath not in files_changed and fpath != "/dev/null":
                    files_changed.append(fpath)
                if line.startswith("+++ ") and fpath:
                    current_file = fpath
                continue

            # Hunk header @@
            hunk_match = _re.match(r"^@@ -(\d+)", line)
            if hunk_match:
                # Flush previous hunk
                if before_lines or after_lines:
                    hunks.append({
                        "file": current_file or "",
                        "before": "\n".join(before_lines),
                        "after": "\n".join(after_lines),
                        "line_start": line_start,
                        "context": context_name,
                    })
                before_lines = []
                after_lines = []
                line_start = int(hunk_match.group(1))
                # Try to extract function name from @@ line
                ctx = _re.search(r"@@\s+(.+)$", line)
                context_name = ctx.group(1).strip() if ctx else ""
                continue

            if line.startswith("-"):
                before_lines.append(line[1:])
            elif line.startswith("+"):
                after_lines.append(line[1:])
            else:
                # Context line
                stripped = line[1:] if line.startswith(" ") else line
                before_lines.append(stripped)
                after_lines.append(stripped)

        # Flush last hunk
        if before_lines or after_lines:
            hunks.append({
                "file": current_file or "",
                "before": "\n".join(before_lines),
                "after": "\n".join(after_lines),
                "line_start": line_start,
                "context": context_name,
            })

        return {
            "format": "unified" if hunks else "prose",
            "files_changed": files_changed,
            "hunks": hunks,
            "raw": raw_diff if hunks else None,
        }

    def _build_diff_object(patch) -> dict:
        """Build a structured diff object from a patch."""
        if isinstance(patch, dict):
            raw = patch.get("unified_diff", "") or ""
            desc = patch.get("explanation", "") or patch.get("description", "")
        elif hasattr(patch, "unified_diff"):
            raw = patch.unified_diff or ""
            desc = getattr(patch, "explanation", "") or ""
        else:
            raw = ""
            desc = str(patch)[:500]

        # Check if it looks like a real unified diff
        is_unified = any(
            raw.lstrip().startswith(marker)
            for marker in ("---", "@@", "diff --git")
        )

        if is_unified and raw.strip():
            return _parse_unified_diff(raw)
        else:
            # Prose fallback
            return {
                "format": "prose",
                "files_changed": [],
                "hunks": [],
                "raw": None,
            }

    # ── Build vulnerabilities list ────────────────────────────
    vulns = []
    all_hyps = progress.get("findings", []) if progress else report_data.get("findings", [])
    for h in (all_hyps or []):
        if not isinstance(h, dict):
            continue
        conf = h.get("confidence", {})
        vulns.append({
            "id": h.get("hypothesis_id", h.get("id", "")),
            "title": h.get("hypothesis", h.get("title", "Unknown")),
            "severity": h.get("severity", "medium"),
            "attack_surface": h.get("attack_surface", ""),
            "confidence": {
                "static": conf.get("static_confidence", 0),
                "exploitability": conf.get("exploitability_confidence", 0),
            },
        })

    # ── Build patches list ────────────────────────────────────
    patches_applied = []
    a5_data = progress.get("patch_result") if progress else report_data.get("patch")
    a6_data = progress.get("agent6_output") if progress else report_data.get("regression")

    # Normalize a5_data
    patch_list = []
    if isinstance(a5_data, dict):
        patch_list = a5_data.get("patches", [])
        if not patch_list and a5_data.get("patch_id"):
            patch_list = [a5_data]
    elif hasattr(a5_data, "patches"):
        patch_list = [
            p.model_dump() if hasattr(p, "model_dump") else p
            for p in a5_data.patches
        ]
    elif isinstance(a5_data, list):
        patch_list = a5_data

    # Sandbox results from A6
    sandbox_tested = False
    sandbox_result_str = "skipped"
    if a6_data:
        a6 = a6_data if isinstance(a6_data, dict) else (a6_data.model_dump() if hasattr(a6_data, "model_dump") else {})
        if a6.get("functional_check_passed") is not None:
            sandbox_tested = True
            sandbox_result_str = "passed" if a6.get("functional_check_passed") else "failed"
    
    sandbox_available = True
    if progress:
        sandbox_available = progress.get("sandbox_available", True)

    for patch in patch_list:
        p = patch if isinstance(patch, dict) else {}
        br = p.get("break_risk", {})
        risk_level = br.get("risk_level", "medium") if isinstance(br, dict) else str(br)

        patches_applied.append({
            "finding_id": p.get("vulnerability_id", ""),
            "title": p.get("explanation", p.get("file", ""))[:120],
            "description": p.get("explanation", ""),
            "break_risk": risk_level,
            "sandbox_tested": sandbox_tested,
            "sandbox_result": sandbox_result_str,
            "diff": _build_diff_object(p),
        })

    # ── Sandbox status ────────────────────────────────────────
    if not sandbox_available:
        sandbox_status = "unavailable"
    elif sandbox_tested:
        sandbox_status = "available"
    else:
        sandbox_status = "skipped"

    # ── Changes summary ───────────────────────────────────────
    changes_parts = []
    for pa in patches_applied:
        if not isinstance(pa, dict):
            continue
        diff_obj = pa.get("diff", {})
        if not isinstance(diff_obj, dict):
            diff_obj = {}
        files = diff_obj.get("files_changed", [])
        file_str = ", ".join([str(f) for f in files[:3]]) if files else pa.get("finding_id", "unknown file")
        desc = str(pa.get("description", ""))[:100]
        line = f"Patched {file_str}: {desc}"
        if not sandbox_tested and sandbox_status == "unavailable":
            line += " (sandbox unavailable — not live-tested)"
        changes_parts.append(line)
    changes_summary = "; ".join(changes_parts) if changes_parts else "No patches were generated in this scan."

    # ── Recommendations ───────────────────────────────────────
    recommendations = []
    if a6_data:
        a6_dict = a6_data if isinstance(a6_data, dict) else (a6_data.model_dump() if hasattr(a6_data, "model_dump") else {})
        exec_summary = a6_dict.get("executive_summary", "")
        if exec_summary:
            # Extract sentences that look like recommendations
            for sent in exec_summary.split(". "):
                s = sent.strip()
                if any(kw in s.lower() for kw in ["recommend", "should", "consider", "ensure", "verify", "review"]):
                    recommendations.append(s + ("." if not s.endswith(".") else ""))
        # Probe-based recommendations
        for pr in a6_dict.get("probe_results", []):
            prd = pr if isinstance(pr, dict) else {}
            if not prd.get("passed", True):
                recommendations.append(f"Address failed probe: {prd.get('description', prd.get('probe_id', 'unknown'))}")
    if not recommendations:
        recommendations.append("Review all findings and apply patches in a staging environment before production deployment.")

    # ── Risk score ────────────────────────────────────────────
    risk_score = 0
    if a6_data:
        a6_dict = a6_data if isinstance(a6_data, dict) else (a6_data.model_dump() if hasattr(a6_data, "model_dump") else {})
        risk_score = a6_dict.get("overall_risk_score", 0)

    completed_at = ""
    if report_entry:
        completed_at = report_entry.get("completed_at", "")
        completed_at = datetime.now(timezone.utc).isoformat()

    repo = ""
    if progress:
        repo = progress.get("repo_path", "")
    if not repo and report_data:
        repo = report_data.get("repo", "")

    # ── Assemble summary object ───────────────────────────────
    summary = {
        "scan_id": scan_id,
        "repo": repo,
        "completed_at": completed_at,
        "risk_score": risk_score,
        "vulnerabilities_found": vulns,
        "patches_applied": patches_applied,
        "sandbox_status": sandbox_status,
        "changes_summary": changes_summary,
        "recommendations": recommendations,
        "narrative": None,
    }

    # ── LLM Narrative ─────────────────────────────────────────
    try:
        from backend.services.tools.dynamic_probes.cerebras_client import call_llm, extract_raw_text

        # Build a smaller payload for the LLM (avoid token overflow)
        llm_payload = {
            "scan_id": scan_id,
            "risk_score": risk_score,
            "vulnerabilities_found": vulns[:10],
            "patches_applied": [
                {k: v for k, v in pa.items() if k != "diff"}
                for pa in patches_applied[:10]
            ],
            "sandbox_status": sandbox_status,
            "changes_summary": changes_summary,
        }

        narrative_prompt = (
            "You are a security audit assistant. Given the following pentest scan results, "
            "write a concise developer-facing summary (max 300 words) explaining:\n"
            "1. What vulnerabilities were found and their severity\n"
            "2. What exact code changes were made or recommended to fix them, "
            "referencing specific files and functions where known\n"
            "3. Whether fixes were sandbox-tested and the result\n"
            "4. What residual risk remains\n\n"
            f"Scan data: {json.dumps(llm_payload)}\n\n"
            "Respond in plain paragraphs. No markdown, no bullet points, no headers."
        )

        response = await call_llm(
            messages=[{"role": "user", "content": narrative_prompt}],
            max_tokens=800,
        )
        narrative_text = extract_raw_text(response)
        if narrative_text:
            summary["narrative"] = narrative_text.strip()
    except Exception as e:
        logger.warning("LLM narrative generation failed: %s\n%s", e, _tb.format_exc()[:500])
        summary["narrative"] = None

    return summary


@router.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "nullbreach-api"}


# ── GraphRAG Endpoints ──

@router.get("/scan/{scan_id}/graph")
async def get_scan_graph_context(scan_id: str):
    """Returns graph-enriched context for a specific scan."""
    try:
        from backend.services.graph.querier import get_graph_context_for_agent2
        return get_graph_context_for_agent2(scan_id)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Graph query failed: {str(e)}")


@router.get("/graph/search")
async def search_vulnerabilities(q: str, limit: int = 5):
    """Semantic search for vulnerabilities across the entire knowledge graph."""
    try:
        from backend.services.graph.querier import semantic_search_cves
        return semantic_search_cves(q, top_k=limit)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Graph search failed: {str(e)}")


app.include_router(router)


if __name__ == "__main__":
    port = int(os.getenv("API_PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port)