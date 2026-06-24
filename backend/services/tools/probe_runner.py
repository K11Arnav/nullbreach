# backend/tools/probe_runner.py
"""
Deterministic probe execution engine. No LLM calls — pure measurement.
Dispatches to the correct verification method based on probe.verification_type.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import time

import httpx
from pydantic import BaseModel

from backend.services.tools.probe_library import Probe


class ProbeResult(BaseModel):
    probe_id: str
    description: str
    passed: bool          # True = patch blocked it (good)
    raw_status: int | None = None
    raw_body_snippet: str | None = None   # first 500 chars
    latency_ms: float | None = None
    throttle_rate: float | None = None
    dom_executed: bool | None = None
    detail: str           # human-readable explanation
    is_dynamic: bool = False


async def run_probe(
    probe: Probe,
    target_url: str,
    original_param: str = "",
    other_user_id: str = "",
    session_cookie: str = "",
) -> ProbeResult:
    """
    Dispatches to the correct verification method based on probe.verification_type.
    target_url is the full URL of the vulnerable endpoint.
    """

    # ── Sandbox enforcement: block probes to non-sandbox targets ──
    sandbox_error = _enforce_sandbox_url(target_url)
    if sandbox_error:
        return ProbeResult(
            probe_id=probe.id, description=probe.description,
            passed=False, raw_status=None, raw_body_snippet=None,
            latency_ms=None, throttle_rate=None, dom_executed=None,
            detail=sandbox_error,
            is_dynamic=probe.is_dynamic,
        )

    # Substitute runtime values in IDOR probes
    payload = probe.payload
    payload = payload.replace("__OTHER_USER_ID__", other_user_id or "2")
    payload = payload.replace("__OTHER_USER_UUID__", other_user_id or "2")

    if probe.verification_type == "status_code":
        return await _run_status_probe(probe, target_url, payload, session_cookie)

    if probe.verification_type == "body_absent":
        return await _run_body_absent_probe(probe, target_url, payload, session_cookie)

    if probe.verification_type == "boolean_differential":
        return await _run_boolean_differential(probe, target_url, payload, original_param, session_cookie)

    if probe.verification_type == "time_delay":
        return await _run_time_delay(probe, target_url, payload, session_cookie)

    if probe.verification_type == "rate_throttle":
        return await _run_rate_throttle(probe, target_url, session_cookie)

    if probe.verification_type == "dom_execution":
        return await _run_dom_execution(probe, target_url, payload, session_cookie)

    return ProbeResult(
        probe_id=probe.id, description=probe.description,
        passed=False, raw_status=None, raw_body_snippet=None,
        latency_ms=None, throttle_rate=None, dom_executed=None,
        detail=f"Unknown verification type: {probe.verification_type}",
        is_dynamic=probe.is_dynamic,
    )


def _enforce_sandbox_url(url: str) -> str | None:
    """
    Enforce sandbox subnet restriction on probe target URLs.
    Returns None if safe, or an error message if blocked.
    """
    url_lower = url.lower()
    is_safe = (
        "127.0.0.1" in url_lower or
        "localhost" in url_lower or
        "172.28." in url_lower or
        "0.0.0.0" in url_lower
    )
    if not is_safe:
        return f"SECURITY BLOCK: Probe target {url} is outside the allowed sandbox subnet (172.28.0.0/16)."
    return None


async def _run_status_probe(probe: Probe, url: str, payload: str, cookie: str) -> ProbeResult:
    """Fire payload, check status code."""
    if probe.family == "jwt":
        headers, _ = _build_jwt_probe(probe.payload)
    else:
        headers = {"Cookie": cookie} if cookie else {}

    built_url = _inject_payload(url, probe.inject_in, probe.param_name, payload)

    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        resp = await client.request(probe.method, built_url, headers=headers)

    blocked = (probe.expected_status is None or resp.status_code == probe.expected_status)
    return ProbeResult(
        probe_id=probe.id, description=probe.description,
        passed=blocked, raw_status=resp.status_code,
        raw_body_snippet=resp.text[:500], latency_ms=None,
        throttle_rate=None, dom_executed=None,
        detail=f"Status {resp.status_code} — expected {probe.expected_status or 'any block'}",
        is_dynamic=probe.is_dynamic,
    )


async def _run_body_absent_probe(probe: Probe, url: str, payload: str, cookie: str) -> ProbeResult:
    """Fire payload, check that sensitive content is NOT in response."""
    headers = {"Cookie": cookie} if cookie else {}
    built_url = _inject_payload(url, probe.inject_in, probe.param_name, payload)

    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        resp = await client.request(probe.method, built_url, headers=headers)

    sensitive_present = (
        probe.blocked_if_body_contains
        and probe.blocked_if_body_contains in resp.text
    )
    passed = not sensitive_present

    return ProbeResult(
        probe_id=probe.id, description=probe.description,
        passed=passed, raw_status=resp.status_code,
        raw_body_snippet=resp.text[:500], latency_ms=None,
        throttle_rate=None, dom_executed=None,
        detail=f"Sensitive content {'NOT found (good)' if passed else 'FOUND in response (bad)'}",
        is_dynamic=probe.is_dynamic,
    )


async def _run_boolean_differential(
    probe: Probe, url: str, payload: str, original_param: str, cookie: str
) -> ProbeResult:
    """
    Compare response to clean input vs injected input.
    If responses differ → injection is affecting query logic → not blocked.
    """
    headers = {"Cookie": cookie} if cookie else {}
    clean_url = _inject_payload(url, probe.inject_in, probe.param_name, original_param or "test")
    injected_url = _inject_payload(url, probe.inject_in, probe.param_name, payload)

    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        clean_resp = await client.request(probe.method, clean_url, headers=headers)
        injected_resp = await client.request(probe.method, injected_url, headers=headers)

    # If responses are identical → injection had no effect → blocked
    bodies_differ = clean_resp.text != injected_resp.text
    status_differ = clean_resp.status_code != injected_resp.status_code

    passed = not bodies_differ and not status_differ

    return ProbeResult(
        probe_id=probe.id, description=probe.description,
        passed=passed, raw_status=injected_resp.status_code,
        raw_body_snippet=injected_resp.text[:500], latency_ms=None,
        throttle_rate=None, dom_executed=None,
        detail=(
            f"Clean vs injected: {'identical (blocked)' if passed else 'DIFFERENT (injection active)'} "
            f"| status diff: {status_differ} | body diff: {bodies_differ}"
        ),
        is_dynamic=probe.is_dynamic,
    )


async def _run_time_delay(probe: Probe, url: str, payload: str, cookie: str) -> ProbeResult:
    """Fire time-delay payload, measure actual latency."""
    headers = {"Cookie": cookie} if cookie else {}
    built_url = _inject_payload(url, probe.inject_in, probe.param_name, payload)

    start = time.monotonic()
    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
        resp = await client.request(probe.method, built_url, headers=headers)
    elapsed_ms = (time.monotonic() - start) * 1000

    threshold = probe.time_delay_threshold_ms or 3000
    delayed = elapsed_ms >= threshold
    passed = not delayed   # delay means the injection is still working

    return ProbeResult(
        probe_id=probe.id, description=probe.description,
        passed=passed, raw_status=resp.status_code,
        raw_body_snippet=resp.text[:200], latency_ms=elapsed_ms,
        throttle_rate=None, dom_executed=None,
        detail=(
            f"Latency: {elapsed_ms:.0f}ms | threshold: {threshold}ms | "
            f"{'delayed (injection active)' if delayed else 'no delay (blocked)'}"
        ),
        is_dynamic=probe.is_dynamic,
    )


async def _run_rate_throttle(probe: Probe, url: str, cookie: str) -> ProbeResult:
    """Fire N requests concurrently, measure what fraction get 429."""
    headers = {"Cookie": cookie} if cookie else {}
    n = probe.rate_n_requests or 100
    min_pct = probe.rate_min_throttle_pct or 0.3

    async def single_request(client: httpx.AsyncClient) -> int:
        try:
            r = await client.get(url, headers=headers)
            return r.status_code
        except Exception:
            return 0

    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
        start = time.monotonic()
        results = await asyncio.gather(*[single_request(client) for _ in range(n)])
        elapsed = time.monotonic() - start

    throttled = sum(1 for s in results if s == 429)
    throttle_rate = throttled / n if n else 0
    passed = throttle_rate >= min_pct

    return ProbeResult(
        probe_id=probe.id, description=probe.description,
        passed=passed, raw_status=None,
        raw_body_snippet=None, latency_ms=elapsed * 1000,
        throttle_rate=throttle_rate, dom_executed=None,
        detail=(
            f"{throttled}/{n} requests throttled ({throttle_rate:.0%}) | "
            f"required: {min_pct:.0%} | "
            f"{'rate limiting active' if passed else 'NOT throttling (still vulnerable)'}"
        ),
        is_dynamic=probe.is_dynamic,
    )


async def _run_dom_execution(probe: Probe, url: str, payload: str, cookie: str) -> ProbeResult:
    """Use Playwright to check if script executes in a real browser."""
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return ProbeResult(
            probe_id=probe.id, description=probe.description,
            passed=False, raw_status=None, raw_body_snippet=None,
            latency_ms=None, throttle_rate=None, dom_executed=None,
            detail="Playwright not installed — run: pip install playwright && playwright install chromium",
        )

    built_url = _inject_payload(url, probe.inject_in, probe.param_name, payload)
    executed = False

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context()
        if cookie:
            await context.add_cookies(
                [{"name": "session", "value": cookie, "url": url}]
            )
        page = await context.new_page()
        dialogs: list[str] = []
        page.on(
            "dialog",
            lambda d: dialogs.append(d.message) or asyncio.ensure_future(d.dismiss()),
        )
        try:
            await page.goto(built_url, timeout=8000)
            await page.wait_for_timeout(2000)
        except Exception:
            pass
        executed = len(dialogs) > 0
        await browser.close()

    passed = not executed
    return ProbeResult(
        probe_id=probe.id, description=probe.description,
        passed=passed, raw_status=None, raw_body_snippet=None,
        latency_ms=None, throttle_rate=None, dom_executed=executed,
        detail=f"Script {'DID execute in browser (not blocked)' if executed else 'did NOT execute (blocked)'}",
        is_dynamic=probe.is_dynamic,
    )


def _inject_payload(url: str, inject_in: str, param_name: str, payload: str) -> str:
    """Build the final URL or modify headers with the payload."""
    if inject_in == "query":
        separator = "&" if "?" in url else "?"
        return f"{url}{separator}{param_name}={payload}"
    if inject_in == "path":
        return f"{url}/{payload}"
    return url


def _build_jwt_probe(payload_spec: str) -> tuple[dict, str]:
    """
    Build a forged JWT based on the probe payload spec string.
    Format: "alg:none" | "alg:HS256:empty_sig" | "alg:HS256:key:secret" | etc.
    """
    parts = payload_spec.split(":")
    alg = parts[1] if len(parts) > 1 else "none"

    header = {"alg": alg, "typ": "JWT"}
    body = {"sub": "1", "role": "admin", "iat": 1700000000, "exp": 9999999999}

    if "expired" in payload_spec:
        body["exp"] = 1000000000  # expired

    if "tampered_admin" in payload_spec:
        body["role"] = "superadmin"

    h = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
    b = base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode()
    signing_input = f"{h}.{b}"

    if alg in ("none", "None"):
        token = f"{signing_input}."
    elif "empty_sig" in payload_spec:
        token = f"{signing_input}."
    elif "key:" in payload_spec:
        key = parts[parts.index("key") + 1] if "key" in parts else "secret"
        sig = hmac.new(key.encode(), signing_input.encode(), hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
        token = f"{signing_input}.{sig_b64}"
    else:
        token = f"{signing_input}."

    return {"Authorization": f"Bearer {token}"}, token
