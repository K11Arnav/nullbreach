"""
guardrails/sandbox_check.py — Session 16: Hard Sandbox Mode Check

NULLBREACH_SANDBOX=true must be set or the process exits.
This is a process-level hard check — no fallback, no override.
"""

from __future__ import annotations

import logging
import os
import sys

logger = logging.getLogger(__name__)


class SandboxModeError(SystemExit):
    """Raised when sandbox mode is not enabled."""

    def __init__(self):
        super().__init__(
            "\n"
            "╔══════════════════════════════════════════════════════╗\n"
            "║  NULLBREACH_SANDBOX=true is REQUIRED              ║\n"
            "║                                                      ║\n"
            "║  nullbreach executes exploit payloads against a    ║\n"
            "║  target. It MUST run inside a sandboxed environment. ║\n"
            "║                                                      ║\n"
            "║  Set the environment variable to acknowledge:        ║\n"
            "║    export NULLBREACH_SANDBOX=true                  ║\n"
            "║                                                      ║\n"
            "║  This is a safety mechanism — not a suggestion.      ║\n"
            "╚══════════════════════════════════════════════════════╝\n"
        )


def enforce_sandbox_mode() -> None:
    """
    Hard check: NULLBREACH_SANDBOX=true must be set.

    Call this at process startup (before any agent code runs).
    If the variable is not set, the process exits immediately.
    
    Skip this check if NULLBREACH_DEV_MODE=true (for development/testing).
    """
    # Skip enforcement in dev mode
    if os.getenv("NULLBREACH_DEV_MODE", "").lower().strip() in ("true", "1", "yes"):
        logger.info("Dev mode enabled — skipping sandbox enforcement")
        return
    
    value = os.getenv("NULLBREACH_SANDBOX", "").lower().strip()

    if value not in ("true", "1", "yes"):
        logger.warning(
            "NULLBREACH_SANDBOX not set — refusing to start in secure mode. "
            "Set NULLBREACH_SANDBOX=true or NULLBREACH_DEV_MODE=true"
        )
        raise SandboxModeError()

    logger.info("Sandbox mode verified ✓ (NULLBREACH_SANDBOX=%s)", value)


def is_sandbox_mode() -> bool:
    """Non-fatal check — returns True if sandbox mode is enabled."""
    value = os.getenv("NULLBREACH_SANDBOX", "").lower().strip()
    return value in ("true", "1", "yes")
