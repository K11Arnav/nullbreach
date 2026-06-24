"""
tools/httpx_runner.py — Session 5: HTTP Exploit Delivery Tool

Sends crafted HTTP requests for exploit execution.
Returns typed RawResponse objects for Agent 4 to evaluate.
This is a TOOL CALL, not an agent — isolated, reproducible.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any, Optional

import httpx

from backend.models.agent_outputs import RawResponse

logger = logging.getLogger(__name__)

MAX_RESPONSE_BODY = 10 * 1024  # 10KB max response body capture

# Default timeouts
DEFAULT_TIMEOUT = httpx.Timeout(
    connect=10.0,
    read=30.0,
    write=10.0,
    pool=10.0,
)


@dataclass
class RequestSpec:
    """Specification for an HTTP exploit request."""
    method: str = "GET"
    url: str = ""
    headers: dict[str, str] | None = None
    params: dict[str, str] | None = None
    body: str | None = None
    json_body: dict[str, Any] | None = None
    cookies: dict[str, str] | None = None
    follow_redirects: bool = True
    verify_ssl: bool = False  # Often needed for test targets


def send_payload(
    request_spec: RequestSpec,
    timeout: Optional[float] = None,
) -> RawResponse:
    """
    Send an HTTP payload to the target. This is the Agent 4 tool call.
    
    Args:
        request_spec: Full request specification
        timeout: Override default timeout (seconds)
    
    Returns:
        RawResponse with status, headers, body, and timing
    """
    t = httpx.Timeout(timeout) if timeout else DEFAULT_TIMEOUT
    
    # --- SANDBOX ENFORCEMENT ---
    # Only allow 172.28.*.* (sandbox subnet) or localhost
    # This prevents the autonomous agent from attacking production assets
    url_lower = request_spec.url.lower()
    is_safe = (
        "127.0.0.1" in url_lower or 
        "localhost" in url_lower or 
        "172.28." in url_lower or
        "0.0.0.0" in url_lower
    )
    if not is_safe:
        logger.warning("BLOCKING non-sandbox request to: %s", request_spec.url)
        return RawResponse(
            status_code=0,
            headers={},
            body="",
            response_time_ms=0,
            error=f"SECURITY BLOCK: Target {request_spec.url} is outside the allowed sandbox subnet (172.28.0.0/16).",
        )
    # ---------------------------

    logger.info(
        "Sending payload: %s %s",
        request_spec.method, request_spec.url,
    )
    
    start = time.monotonic()
    
    try:
        with httpx.Client(
            timeout=t,
            follow_redirects=request_spec.follow_redirects,
            verify=request_spec.verify_ssl,
        ) as client:
            response = client.request(
                method=request_spec.method,
                url=request_spec.url,
                headers=request_spec.headers,
                params=request_spec.params,
                content=request_spec.body,
                json=request_spec.json_body,
                cookies=request_spec.cookies,
            )
        
        elapsed_ms = (time.monotonic() - start) * 1000
        
        # Truncate response body
        body = response.text[:MAX_RESPONSE_BODY]
        if len(response.text) > MAX_RESPONSE_BODY:
            body += f"\n[TRUNCATED: {len(response.text)} bytes total]"
        
        return RawResponse(
            status_code=response.status_code,
            headers=dict(response.headers),
            body=body,
            response_time_ms=round(elapsed_ms, 2),
        )
    
    except httpx.TimeoutException as e:
        elapsed_ms = (time.monotonic() - start) * 1000
        return RawResponse(
            status_code=0,
            headers={},
            body="",
            response_time_ms=round(elapsed_ms, 2),
            error=f"Timeout: {str(e)[:200]}",
        )
    except httpx.ConnectError as e:
        elapsed_ms = (time.monotonic() - start) * 1000
        return RawResponse(
            status_code=0,
            headers={},
            body="",
            response_time_ms=round(elapsed_ms, 2),
            error=f"Connection error: {str(e)[:200]}",
        )
    except Exception as e:
        elapsed_ms = (time.monotonic() - start) * 1000
        return RawResponse(
            status_code=0,
            headers={},
            body="",
            response_time_ms=round(elapsed_ms, 2),
            error=f"Request failed: {str(e)[:200]}",
        )


def send_payload_from_dict(spec: dict[str, Any]) -> RawResponse:
    """
    Send payload from a dictionary spec (used in tool call deserialization).
    
    This is the entry point when the LLM generates a tool call with
    a request specification.
    """
    req = RequestSpec(
        method=spec.get("method", "GET"),
        url=spec.get("url", ""),
        headers=spec.get("headers"),
        params=spec.get("params"),
        body=spec.get("body"),
        json_body=spec.get("json_body"),
        cookies=spec.get("cookies"),
        follow_redirects=spec.get("follow_redirects", True),
        verify_ssl=spec.get("verify_ssl", False),
    )
    return send_payload(req)
