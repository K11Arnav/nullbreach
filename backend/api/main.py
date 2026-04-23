"""
API Server - FastAPI backend for NULLBREACH
Provides REST endpoints and SSE for real-time agent events.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import queue
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

import uvicorn
from dotenv import load_dotenv
from fastapi import APIRouter, BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel


sys.path.insert(0, str(Path(__file__).parent.parent))

from graph.pipeline import build_pipeline, create_initial_state
from memory.scan_history import ScanHistory
from preflight.secret_scrubber import scrub_directory, reset_redaction_log
from preflight.validator import validate_repo
from schemas.agent_outputs import PreflightConfig

load_dotenv()
logger = logging.getLogger(__name__)

app = FastAPI(title="NULLBREACH API", version="0.2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

router = APIRouter()

event_queues: dict[str, asyncio.Queue] = {}
scan_states: dict[str, dict] = {}
scan_progress: dict[str, dict] = {}


class ScanRequest(BaseModel):
    repo_path: str
    max_loops: int = 5
    sandbox: bool = False


class FindingUpdate(BaseModel):
    status: str
    context: Optional[str] = None


def emit_event(scan_id: str, event_type: str, data: dict):
    """Add an event to the scan's event queue."""
    if scan_id in event_queues:
        try:
            event_queues[scan_id].put_nowait({
                "type": event_type,
                "data": data,
            })
        except asyncio.QueueFull:
            pass


async def event_stream(scan_id: str):
    """Generator for SSE events."""
    if scan_id not in event_queues:
        event_queues[scan_id] = asyncio.Queue(maxsize=100)

    q = event_queues[scan_id]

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


async def run_scan(scan_id: str, repo_path: str, max_loops: int):
    """Run the scan in background."""
    try:
        emit_event(scan_id, "scan_started", {"scan_id": scan_id})

        history = ScanHistory()
        history.start_scan(repo_path, scan_id)

        emit_event(scan_id, "agent_event", {
            "timestamp": "00:00:00",
            "agent": "Pre-flight",
            "agentCode": "PF",
            "type": "info",
            "message": "Starting scan...",
            "detail": f"Target: {repo_path}"
        })

        config = PreflightConfig(
            max_uncompressed_mb=int(os.getenv("MAX_UNCOMPRESSED_MB", "500")),
            max_tokens_per_file=int(os.getenv("MAX_TOKENS_PER_FILE", "8000")),
        )

        with_validation = validate_repo(repo_path, config)
        if with_validation.resolved_path:
            repo_path = with_validation.resolved_path

        scan_progress[scan_id] = {
            "phase": "preflight",
            "status": "running",
            "validation": with_validation.model_dump() if with_validation else None
        }

        if not with_validation.safe:
            emit_event(scan_id, "scan_failed", {"error": "Pre-flight validation failed"})
            history.fail_scan(scan_id, "Pre-flight validation failed")
            return

        emit_event(scan_id, "agent_event", {
            "timestamp": "00:00:01",
            "agent": "Pre-flight",
            "agentCode": "PF",
            "type": "info",
            "message": "Repo validated",
            "detail": f"{with_validation.stats.get('files_scanned', 0)} files · {with_validation.stats.get('lines_scanned', 0)} LOC"
        })

        if with_validation.warnings:
            for w in with_validation.warnings:
                emit_event(scan_id, "agent_event", {
                    "timestamp": "00:00:01",
                    "agent": "Pre-flight",
                    "agentCode": "PF",
                    "type": "warn",
                    "message": "Warning",
                    "detail": w
                })

        reset_redaction_log()
        scrub_result = scrub_directory(repo_path, use_detect_secrets=True)

        if scrub_result["total_redactions"] > 0:
            emit_event(scan_id, "agent_event", {
                "timestamp": "00:00:02",
                "agent": "Pre-flight",
                "agentCode": "PF",
                "type": "warn",
                "message": f"{scrub_result['total_redactions']} secrets redacted",
                "detail": f"Files: {scrub_result['files_scrubbed']}"
            })

        def emit_wrapper(agent_code: str, type: str, payload: dict):
            emit_event(scan_id, "agent_event", {
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "agent": agent_code,
                "agentCode": agent_code,
                "type": type,
                "message": payload.get("message", ""),
                "detail": payload.get("detail", ""),
                "payload": payload.get("payload")
            })
            # Also store findings for the GET /findings endpoint
            if type == "finding" and "payload" in payload:
                if "findings" not in scan_progress[scan_id]:
                    scan_progress[scan_id]["findings"] = []
                scan_progress[scan_id]["findings"].append(payload["payload"])

        pipeline = build_pipeline()
        initial_state = create_initial_state(
            scan_id=scan_id,
            repo_path=repo_path,
            max_loops=max_loops,
            memory_backend=os.getenv("MEMORY_BACKEND", "sqlite"),
            checkpoint_enabled=True,
            emit_fn=emit_wrapper
        )

        scan_progress[scan_id].update({
            "phase": "pipeline",
            "status": "running",
            "current_agent": "agent1",
            "findings": []
        })

        final_state = pipeline.invoke(initial_state)

        if final_state.get("completed"):
            scan_progress[scan_id]["status"] = "completed"
            
            agent2_out = final_state.get("agent2_output")
            agent6_out = final_state.get("agent6_output")
            
            scan_progress[scan_id]["result"] = {
                "risk_score": agent6_out.overall_risk_score if agent6_out else 0,
                "findings_count": len(agent2_out.hypotheses) if agent2_out else 0,
            }

            history.complete_scan(
                scan_id,
                vulns_found=len(agent2_out.hypotheses) if agent2_out else 0,
                vulns_fixed=0,
                exploits_successful=len(agent6_out.replay_results) if agent6_out else 0,
            )

            emit_event(scan_id, "scan_completed", {
                "scan_id": scan_id,
                "findings_count": len(agent2_out.hypotheses) if agent2_out else 0
            })
        else:
            scan_progress[scan_id]["status"] = "failed"
            errors = final_state.get("errors", [])
            history.fail_scan(scan_id, "; ".join(errors) if errors else "Unknown")
            emit_event(scan_id, "scan_failed", {"error": "; ".join(errors)})

    except Exception as e:
        logger.exception(f"Scan {scan_id} failed")
        scan_progress[scan_id] = {"status": "failed", "error": str(e)}
        emit_event(scan_id, "scan_failed", {"error": str(e)})


@router.post("/scan")
async def create_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Start a new scan."""
    scan_id = str(uuid.uuid4())

    event_queues[scan_id] = asyncio.Queue(maxsize=100)
    scan_progress[scan_id] = {"status": "starting"}

    background_tasks.add_task(run_scan, scan_id, request.repo_path, request.max_loops)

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


@router.post("/scan/{scan_id}/finding/{finding_id}")
async def update_finding(scan_id: str, finding_id: str, update: FindingUpdate):
    """Update finding status (approve/dismiss)."""
    emit_event(scan_id, "finding_updated", {
        "finding_id": finding_id,
        "status": update.status,
        "context": update.context,
    })

    return {"status": "updated", "finding_id": finding_id}


@router.get("/scan/{scan_id}/report")
async def get_report(scan_id: str):
    """Generate a full report for a scan."""
    if scan_id not in scan_progress:
        history = ScanHistory()
        scan = history.get_scan(scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        # Return historical record if active session is gone
        return {
            "summary": {
                "critical": 0, "high": 0, "medium": 0, "low": 0,
                "redacted_count": 0,
                "risk_score": 0
            },
            "findings": [],
            "patches": [],
            "audit_log": []
        }

    progress = scan_progress[scan_id]
    findings = progress.get("findings", [])
    
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = f.get("severity", "medium").lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
            
    return {
        "summary": {
            **severity_counts,
            "redacted_count": progress.get("secrets_redacted", 0),
            "risk_score": progress.get("result", {}).get("risk_score", 0)
        },
        "findings": findings,
        "patches": progress.get("patches", []),
        "audit_log": progress.get("audit_log", [])
    }


@router.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "nullbreach-api"}


app.include_router(router)


if __name__ == "__main__":
    port = int(os.getenv("API_PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port)