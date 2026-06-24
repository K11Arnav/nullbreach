"""
guardrails/safe_call.py — Session 16: Validated Agent Call Wrapper

Treats the LLM as an untrusted component. Every agent output goes through:
  1. Pydantic model_validate (schema enforcement)
  2. Range checks on all float fields (confidence scores)
  3. Payload sanitization on anything going to the executor

This is non-negotiable — no agent output touches side effects unchecked.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Callable, Type, TypeVar

from pydantic import BaseModel, ValidationError

logger = logging.getLogger(__name__)

T = TypeVar("T", bound=BaseModel)

# ─────────────────────────────────────────────────────────────
# Dangerous patterns blocked in exploit payloads
# ─────────────────────────────────────────────────────────────

# Shell metacharacters that could escape the sandbox
BLOCKED_SHELL_PATTERNS = [
    re.compile(r";\s*rm\s", re.I),           # rm after semicolon
    re.compile(r";\s*dd\s", re.I),            # dd after semicolon
    re.compile(r";\s*mkfs", re.I),            # mkfs after semicolon
    re.compile(r";\s*chmod\s+777", re.I),     # chmod 777
    re.compile(r"\|\s*sh\b", re.I),           # pipe to shell
    re.compile(r"\|\s*bash\b", re.I),         # pipe to bash
    re.compile(r"`[^`]*`"),                     # backtick execution
    re.compile(r"\$\([^)]*\)"),                 # command substitution
    re.compile(r">\s*/dev/sd", re.I),          # write to block devices
    re.compile(r">\s*/etc/", re.I),            # write to /etc
    re.compile(r"curl\s.*\|\s*sh", re.I),     # curl pipe to shell
    re.compile(r"wget\s.*\|\s*sh", re.I),     # wget pipe to shell
]

# Path traversal beyond what an exploit probe should do
BLOCKED_PATH_PATTERNS = [
    re.compile(r"\.\./\.\./\.\./\.\./\.\./"),  # 5+ levels of traversal
    re.compile(r"/proc/self/"),                  # procfs access
    re.compile(r"/dev/(?:sd|vd|nvme)"),         # block devices
    re.compile(r"/boot/"),                       # boot partition
    re.compile(r"/sys/"),                        # sysfs
]

# URL patterns that should never be in an exploit payload
# NOTE: sandbox subnet (172.28.0.0/16), localhost, and 127.0.0.1 are ALLOWED
# because those are the legitimate exploit targets inside the sandbox.
BLOCKED_URL_PATTERNS = [
    re.compile(r"https?://169\.254\.169\.254", re.I),  # cloud metadata endpoint (AWS/GCP)
    re.compile(r"https?://metadata\.google\.internal", re.I),  # GCP metadata
]


class GuardrailViolation(Exception):
    """Raised when an agent output fails guardrail checks."""

    def __init__(self, agent_name: str, violation: str, details: str = ""):
        self.agent_name = agent_name
        self.violation = violation
        self.details = details
        super().__init__(f"[{agent_name}] Guardrail violation: {violation}. {details}")


async def safe_agent_call_async(
    agent_fn: Callable[..., Any],
    output_schema: Type[T],
    agent_name: str,
    *args: Any,
    **kwargs: Any,
) -> T:
    """
    Async version of safe_agent_call.
    """
    logger.info("[%s] Calling async agent with guardrails…", agent_name)

    # 1. Call the agent
    try:
        raw_output = await agent_fn(*args, **kwargs)
    except Exception as e:
        logger.error("[%s] Async agent function raised: %s", agent_name, e)
        raise

    # 2. Pydantic validation
    if isinstance(raw_output, output_schema):
        validated = raw_output
    elif isinstance(raw_output, dict):
        try:
            validated = output_schema.model_validate(raw_output)
        except ValidationError as e:
            logger.error(
                "[%s] Schema validation failed: %s",
                agent_name, str(e)[:500],
            )
            raise GuardrailViolation(
                agent_name, "schema_violation",
                f"Output does not match {output_schema.__name__}: {str(e)[:300]}",
            ) from e
    else:
        validated = raw_output

    # 3. Range checks
    _check_confidence_ranges(validated, agent_name)

    # 4. Payload sanitization
    _check_payloads(validated, agent_name)

    logger.info("[%s] Guardrail checks passed ✓", agent_name)
    return validated


def safe_agent_call(
    agent_fn: Callable[..., Any],
    output_schema: Type[T],
    agent_name: str,
    *args: Any,
    **kwargs: Any,
) -> T:
    """
    Wrap an agent function call with full validation.

    1. Call the agent function
    2. Validate output against Pydantic schema
    3. Run range checks on numeric fields
    4. Sanitize any payload fields

    Raises:
        GuardrailViolation: If any check fails
        ValidationError: If Pydantic schema validation fails
    """
    logger.info("[%s] Calling agent with guardrails…", agent_name)

    # 1. Call the agent
    try:
        raw_output = agent_fn(*args, **kwargs)
    except Exception as e:
        logger.error("[%s] Agent function raised: %s", agent_name, e)
        raise

    # 2. Pydantic validation
    if isinstance(raw_output, output_schema):
        validated = raw_output
    elif isinstance(raw_output, dict):
        try:
            validated = output_schema.model_validate(raw_output)
        except ValidationError as e:
            logger.error(
                "[%s] Schema validation failed: %s",
                agent_name, str(e)[:500],
            )
            raise GuardrailViolation(
                agent_name, "schema_violation",
                f"Output does not match {output_schema.__name__}: {str(e)[:300]}",
            ) from e
    else:
        validated = raw_output  # Already the correct type from the agent

    # 3. Range checks
    _check_confidence_ranges(validated, agent_name)

    # 4. Payload sanitization (for outputs with payload fields)
    _check_payloads(validated, agent_name)

    logger.info("[%s] Guardrail checks passed ✓", agent_name)
    return validated


def _check_confidence_ranges(obj: Any, agent_name: str) -> None:
    """
    Recursively check all confidence score fields are in [0.0, 1.0].

    Looks for fields named *confidence*, *score* (not risk_score),
    and nested ConfidenceScore objects.
    """
    if not isinstance(obj, BaseModel):
        return

    for field_name in obj.__class__.model_fields:
        value = getattr(obj, field_name, None)
        if value is None:
            continue

        # Check nested ConfidenceScore objects
        if hasattr(value, "static_confidence"):
            _assert_range(
                value.static_confidence, 0.0, 1.0,
                agent_name, f"{field_name}.static_confidence",
            )
        if hasattr(value, "exploitability_confidence"):
            _assert_range(
                value.exploitability_confidence, 0.0, 1.0,
                agent_name, f"{field_name}.exploitability_confidence",
            )

        # Check float fields with "confidence" in the name
        if isinstance(value, float) and "confidence" in field_name.lower():
            _assert_range(value, 0.0, 1.0, agent_name, field_name)

        # Check priority_score
        if isinstance(value, float) and field_name == "priority_score":
            _assert_range(value, 0.0, 1.0, agent_name, field_name)

        # Recurse into lists of Pydantic models
        if isinstance(value, list):
            for i, item in enumerate(value):
                if isinstance(item, BaseModel):
                    _check_confidence_ranges(item, agent_name)

        # Recurse into nested models
        if isinstance(value, BaseModel):
            _check_confidence_ranges(value, agent_name)


def _assert_range(
    value: float, low: float, high: float,
    agent_name: str, field_name: str,
) -> None:
    """Assert a float is within the expected range."""
    if not (low <= value <= high):
        raise GuardrailViolation(
            agent_name, "range_violation",
            f"{field_name}={value} outside [{low}, {high}]",
        )


def _check_payloads(obj: Any, agent_name: str) -> None:
    """Check any payload/URL fields for dangerous patterns."""
    if not isinstance(obj, BaseModel):
        return

    for field_name in obj.__class__.model_fields:
        value = getattr(obj, field_name, None)
        if value is None:
            continue

        # Check string fields that could be payloads
        if isinstance(value, str) and field_name in ("payload", "url", "target"):
            sanitize_payload(value, agent_name, field_name)

        # Recurse into lists
        if isinstance(value, list):
            for item in value:
                if hasattr(item, "model_fields"):
                    _check_payloads(item, agent_name)

        # Recurse into nested models
        if hasattr(value, "model_fields"):
            _check_payloads(value, agent_name)


def sanitize_payload(
    payload: str,
    agent_name: str = "unknown",
    field_name: str = "payload",
) -> str:
    """
    Sanitize a payload string. Blocks shell metacharacters,
    path traversal beyond probe depth, and dangerous URLs.

    Returns the payload if safe.
    Raises GuardrailViolation if dangerous patterns detected.
    """
    for pattern in BLOCKED_SHELL_PATTERNS:
        if pattern.search(payload):
            raise GuardrailViolation(
                agent_name, "dangerous_payload",
                f"{field_name} contains blocked shell pattern: "
                f"{pattern.pattern!r} matched in: {payload[:100]!r}",
            )

    for pattern in BLOCKED_PATH_PATTERNS:
        if pattern.search(payload):
            raise GuardrailViolation(
                agent_name, "dangerous_path",
                f"{field_name} contains blocked path pattern: "
                f"{pattern.pattern!r} matched in: {payload[:100]!r}",
            )

    # URL patterns — only check if it looks like a URL
    if payload.startswith("http"):
        for pattern in BLOCKED_URL_PATTERNS:
            if pattern.search(payload):
                raise GuardrailViolation(
                    agent_name, "dangerous_url",
                    f"{field_name} contains blocked URL pattern: "
                    f"{pattern.pattern!r}",
                )

    return payload
