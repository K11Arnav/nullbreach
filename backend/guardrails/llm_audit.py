"""
guardrails/llm_audit.py — Session 16: LLM Call Audit Logger

Every LLM call logs: model, token usage, agent name, timestamp.
Not just errors — every single call gets an append-only audit entry.

Audit log is written BEFORE the action it records, not after.
"""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

DEFAULT_LLM_AUDIT_PATH = "llm_audit.jsonl"


class LLMAuditLogger:
    """
    Append-only audit logger for all LLM interactions.

    Every call to Claude is logged with:
      - timestamp (before the call)
      - agent_name
      - model
      - input_tokens / output_tokens
      - tool_name (if forced tool use)
      - duration_ms
      - success / error
    """

    def __init__(self, audit_path: str = DEFAULT_LLM_AUDIT_PATH):
        self.audit_path = Path(audit_path)
        self._ensure_file()

    def _ensure_file(self) -> None:
        """Ensure audit file exists."""
        self.audit_path.touch(exist_ok=True)

    def log_call_start(
        self,
        agent_name: str,
        model: str,
        tool_name: Optional[str] = None,
        prompt_preview: Optional[str] = None,
    ) -> dict[str, Any]:
        """
        Log BEFORE the LLM call is made. Returns a context dict
        to pass to log_call_end.

        The audit entry is written NOW — before the call executes.
        If the process crashes during the LLM call, the intent is still recorded.
        """
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "agent": agent_name,
            "model": model,
            "tool": tool_name,
            "status": "started",
            "prompt_preview": (prompt_preview or "")[:200],
        }

        self._append(entry)

        return {
            "start_time": time.monotonic(),
            "agent_name": agent_name,
            "model": model,
            "tool_name": tool_name,
        }

    def log_call_end(
        self,
        context: dict[str, Any],
        input_tokens: int = 0,
        output_tokens: int = 0,
        success: bool = True,
        error: Optional[str] = None,
        stop_reason: Optional[str] = None,
    ) -> None:
        """
        Log AFTER the LLM call completes (success or failure).
        """
        duration_ms = (time.monotonic() - context["start_time"]) * 1000

        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "agent": context["agent_name"],
            "model": context["model"],
            "tool": context.get("tool_name"),
            "status": "success" if success else "error",
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": input_tokens + output_tokens,
            "duration_ms": round(duration_ms, 1),
            "stop_reason": stop_reason,
            "error": error[:500] if error else None,
        }

        self._append(entry)

        if success:
            logger.info(
                "[LLM] %s → %s | %d+%d tokens | %.0fms",
                context["agent_name"], context["model"],
                input_tokens, output_tokens, duration_ms,
            )
        else:
            logger.warning(
                "[LLM] %s → %s | FAILED: %s | %.0fms",
                context["agent_name"], context["model"],
                error[:100] if error else "unknown", duration_ms,
            )

    def _append(self, entry: dict[str, Any]) -> None:
        """Append an entry to the audit log (append-only)."""
        try:
            with open(self.audit_path, "a") as f:
                f.write(json.dumps(entry, default=str) + "\n")
        except OSError as e:
            logger.error("Failed to write LLM audit log: %s", e)

    def get_summary(self) -> dict[str, Any]:
        """Get aggregate statistics from the audit log."""
        total_calls = 0
        total_tokens = 0
        total_errors = 0
        total_duration_ms = 0.0
        by_agent: dict[str, int] = {}

        try:
            with open(self.audit_path, "r") as f:
                for line in f:
                    try:
                        entry = json.loads(line)
                        if entry.get("status") == "success":
                            total_calls += 1
                            total_tokens += entry.get("total_tokens", 0)
                            total_duration_ms += entry.get("duration_ms", 0)
                            agent = entry.get("agent", "unknown")
                            by_agent[agent] = by_agent.get(agent, 0) + 1
                        elif entry.get("status") == "error":
                            total_errors += 1
                    except json.JSONDecodeError:
                        continue
        except FileNotFoundError:
            pass

        return {
            "total_calls": total_calls,
            "total_tokens": total_tokens,
            "total_errors": total_errors,
            "total_duration_ms": round(total_duration_ms, 1),
            "avg_tokens_per_call": (
                round(total_tokens / total_calls) if total_calls > 0 else 0
            ),
            "by_agent": by_agent,
        }


# Singleton instance
_audit_logger: Optional[LLMAuditLogger] = None


def get_llm_audit_logger() -> LLMAuditLogger:
    """Get the global LLM audit logger singleton."""
    global _audit_logger
    if _audit_logger is None:
        _audit_logger = LLMAuditLogger()
    return _audit_logger
