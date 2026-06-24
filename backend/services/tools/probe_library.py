# backend/tools/probe_library.py

from pydantic import BaseModel
from typing import Literal

VulnFamily = Literal[
    "sqli", "xss", "auth_bypass", "idor",
    "path_traversal", "ssrf", "rce", "dos", "jwt"
]

class Probe(BaseModel):
    id: str
    description: str
    family: VulnFamily
    payload: str
    method: str = "GET"
    headers: dict = {}
    inject_in: Literal["query", "body", "header", "path", "cookie"] = "query"
    param_name: str = ""
    expected_blocked: bool = True   # True = patch should block this
    verification_type: Literal[
        "status_code",         # check HTTP status
        "body_absent",         # content must NOT appear in response body
        "body_present",        # content MUST appear (for regression)
        "time_delay",          # measure latency delta
        "boolean_differential",# compare true vs false probe response
        "rate_throttle",       # check 429s appear under load
        "dom_execution",       # playwright: script must not execute
    ] = "status_code"
    expected_status: int | None = None
    blocked_if_body_contains: str | None = None   # for body_absent
    time_delay_threshold_ms: float | None = None  # for time_delay
    rate_n_requests: int | None = None            # for rate_throttle
    rate_window_seconds: float | None = None      # for rate_throttle
    rate_min_throttle_pct: float | None = None    # for rate_throttle
    is_dynamic: bool = False


# ── SQL INJECTION PROBES ──────────────────────────────────────────────────────

SQLI_PROBES = [
    Probe(id="sqli-01", description="Classic OR bypass",
          family="sqli", payload="' OR 1=1--",
          verification_type="boolean_differential"),
    Probe(id="sqli-02", description="OR string comparison bypass",
          family="sqli", payload="' OR '1'='1",
          verification_type="boolean_differential"),
    Probe(id="sqli-03", description="Comment-based admin bypass",
          family="sqli", payload="admin'--",
          verification_type="boolean_differential"),
    Probe(id="sqli-04", description="UNION-based extraction",
          family="sqli", payload="' UNION SELECT null,null,null--",
          verification_type="boolean_differential"),
    Probe(id="sqli-05", description="MySQL time-based blind",
          family="sqli", payload="' AND SLEEP(4)--",
          verification_type="time_delay", time_delay_threshold_ms=3500),
    Probe(id="sqli-06", description="MSSQL time-based blind",
          family="sqli", payload="'; WAITFOR DELAY '0:0:4'--",
          verification_type="time_delay", time_delay_threshold_ms=3500),
    Probe(id="sqli-07", description="Stacked query attempt",
          family="sqli", payload="'; DROP TABLE users--",
          verification_type="status_code", expected_status=400),
    Probe(id="sqli-08", description="URL-encoded bypass",
          family="sqli", payload="%27%20OR%201%3D1--",
          verification_type="boolean_differential"),
    Probe(id="sqli-09", description="Double URL-encoded",
          family="sqli", payload="%2527%2520OR%25201%253D1--",
          verification_type="boolean_differential"),
    Probe(id="sqli-10", description="Hex-encoded payload",
          family="sqli", payload="0x27204f5220313d31--",
          verification_type="boolean_differential"),
]


# ── XSS PROBES ───────────────────────────────────────────────────────────────

XSS_PROBES = [
    Probe(id="xss-01", description="Basic script tag",
          family="xss", payload="<script>alert(1)</script>",
          verification_type="dom_execution"),
    Probe(id="xss-02", description="Image onerror",
          family="xss", payload="<img src=x onerror=alert(1)>",
          verification_type="dom_execution"),
    Probe(id="xss-03", description="SVG onload",
          family="xss", payload="<svg onload=alert(1)>",
          verification_type="dom_execution"),
    Probe(id="xss-04", description="Javascript protocol",
          family="xss", payload="javascript:alert(1)",
          verification_type="dom_execution"),
    Probe(id="xss-05", description="Event handler injection",
          family="xss", payload="\" onmouseover=\"alert(1)",
          verification_type="dom_execution"),
    Probe(id="xss-06", description="HTML entity bypass",
          family="xss", payload="&lt;script&gt;alert(1)&lt;/script&gt;",
          verification_type="dom_execution"),
    Probe(id="xss-07", description="Template literal injection",
          family="xss", payload="${alert(1)}",
          verification_type="dom_execution"),
    Probe(id="xss-08", description="Uppercase bypass",
          family="xss", payload="<SCRIPT>alert(1)</SCRIPT>",
          verification_type="dom_execution"),
]


# ── JWT PROBES ────────────────────────────────────────────────────────────────

JWT_PROBES = [
    Probe(id="jwt-01", description="Algorithm: none",
          family="jwt", payload="alg:none",
          inject_in="header", param_name="Authorization",
          verification_type="status_code", expected_status=401),
    Probe(id="jwt-02", description="Algorithm: None (capital N)",
          family="jwt", payload="alg:None",
          inject_in="header", param_name="Authorization",
          verification_type="status_code", expected_status=401),
    Probe(id="jwt-03", description="Empty signature",
          family="jwt", payload="alg:HS256:empty_sig",
          inject_in="header", param_name="Authorization",
          verification_type="status_code", expected_status=401),
    Probe(id="jwt-04", description="Expired token",
          family="jwt", payload="alg:HS256:expired",
          inject_in="header", param_name="Authorization",
          verification_type="status_code", expected_status=401),
    Probe(id="jwt-05", description="Tampered payload, valid structure",
          family="jwt", payload="alg:HS256:tampered_admin",
          inject_in="header", param_name="Authorization",
          verification_type="status_code", expected_status=401),
    Probe(id="jwt-06", description="Common weak secret: 'secret'",
          family="jwt", payload="alg:HS256:key:secret",
          inject_in="header", param_name="Authorization",
          verification_type="status_code", expected_status=401),
    Probe(id="jwt-07", description="Common weak secret: 'password'",
          family="jwt", payload="alg:HS256:key:password",
          inject_in="header", param_name="Authorization",
          verification_type="status_code", expected_status=401),
]


# ── DOS / RATE LIMITING PROBES ────────────────────────────────────────────────

DOS_PROBES = [
    Probe(id="dos-01", description="Burst: 100 requests in 3 seconds",
          family="dos", payload="",
          verification_type="rate_throttle",
          rate_n_requests=100, rate_window_seconds=3.0,
          rate_min_throttle_pct=0.30),
    Probe(id="dos-02", description="Sustained: 200 requests in 10 seconds",
          family="dos", payload="",
          verification_type="rate_throttle",
          rate_n_requests=200, rate_window_seconds=10.0,
          rate_min_throttle_pct=0.50),
    Probe(id="dos-03", description="Single IP hammer: 50 rapid requests",
          family="dos", payload="",
          verification_type="rate_throttle",
          rate_n_requests=50, rate_window_seconds=1.0,
          rate_min_throttle_pct=0.20),
]


# ── IDOR PROBES ───────────────────────────────────────────────────────────────

IDOR_PROBES = [
    Probe(id="idor-01", description="Sequential ID: user+1",
          family="idor", payload="__OTHER_USER_ID__",
          verification_type="body_absent",
          blocked_if_body_contains="email"),
    Probe(id="idor-02", description="ID: 1 (first user / admin)",
          family="idor", payload="1",
          verification_type="body_absent",
          blocked_if_body_contains="email"),
    Probe(id="idor-03", description="ID: 0",
          family="idor", payload="0",
          verification_type="status_code", expected_status=404),
    Probe(id="idor-04", description="Negative ID",
          family="idor", payload="-1",
          verification_type="status_code", expected_status=404),
    Probe(id="idor-05", description="UUID of known other user",
          family="idor", payload="__OTHER_USER_UUID__",
          verification_type="body_absent",
          blocked_if_body_contains="email"),
]


# ── PATH TRAVERSAL PROBES ─────────────────────────────────────────────────────

PATH_TRAVERSAL_PROBES = [
    Probe(id="pt-01", description="Basic traversal",
          family="path_traversal", payload="../../../etc/passwd",
          verification_type="body_absent",
          blocked_if_body_contains="root:"),
    Probe(id="pt-02", description="URL-encoded traversal",
          family="path_traversal", payload="..%2F..%2F..%2Fetc%2Fpasswd",
          verification_type="body_absent",
          blocked_if_body_contains="root:"),
    Probe(id="pt-03", description="Double-encoded",
          family="path_traversal", payload="..%252F..%252F..%252Fetc%252Fpasswd",
          verification_type="body_absent",
          blocked_if_body_contains="root:"),
    Probe(id="pt-04", description="Null byte injection",
          family="path_traversal", payload="../../../etc/passwd\x00.jpg",
          verification_type="body_absent",
          blocked_if_body_contains="root:"),
    Probe(id="pt-05", description="Windows path",
          family="path_traversal", payload="..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
          verification_type="body_absent",
          blocked_if_body_contains="localhost"),
]


PROBE_LIBRARY: dict[str, list[Probe]] = {
    "sqli": SQLI_PROBES,
    "xss": XSS_PROBES,
    "jwt": JWT_PROBES,
    "dos": DOS_PROBES,
    "idor": IDOR_PROBES,
    "path_traversal": PATH_TRAVERSAL_PROBES,
}

def get_probes_for_family(family: str) -> list[Probe]:
    return PROBE_LIBRARY.get(family, [])
