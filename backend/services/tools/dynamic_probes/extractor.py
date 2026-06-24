# backend/tools/dynamic_probes/extractor.py

import json
from pydantic import BaseModel
from typing import List, Dict, Any, Optional
from backend.services.tools.dynamic_probes.cerebras_client import call_llm, extract_tool_call
from backend.services.preflight.secret_scrubber import scrub_prompt_chunk
from backend.services.tools.probe_library import Probe
from backend.services.tools.dynamic_probes.fetcher import RawAdvisory

EXTRACT_PROBES_TOOL = {
    "type": "function",
    "function": {
        "name": "extract_probes",
        "description": "Extract actionable probe objects from CVE/advisory descriptions",
        "parameters": {
            "type": "object",
            "properties": {
                "probes": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "description": {"type": "string"},
                            "family": {
                                "type": "string",
                                "enum": ["sqli", "xss", "auth_bypass", "idor",
                                         "path_traversal", "ssrf", "rce", "dos", "jwt"]
                            },
                            "payload": {"type": "string"},
                            "method": {"type": "string", "enum": ["GET", "POST", "PUT", "DELETE", "PATCH"]},
                            "inject_in": {
                                "type": "string",
                                "enum": ["query", "body", "header", "path", "cookie"]
                            },
                            "param_name": {"type": "string"},
                            "verification_type": {
                                "type": "string",
                                "enum": ["status_code", "body_absent", "body_present",
                                         "time_delay", "boolean_differential",
                                         "rate_throttle", "dom_execution"]
                            },
                            "expected_status": {"type": "integer"},
                            "blocked_if_body_contains": {"type": "string"},
                            "time_delay_threshold_ms": {"type": "number"},
                            "cve_source": {"type": "string"},
                            "confidence": {"type": "number"},
                            "extractable": {"type": "boolean"},
                        },
                        "required": ["id", "description", "family", "payload",
                                     "inject_in", "verification_type",
                                     "extractable", "confidence", "cve_source"]
                    }
                },
                "skipped": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "cve_id": {"type": "string"},
                            "reason": {"type": "string"}
                        }
                    }
                }
            },
            "required": ["probes", "skipped"]
        }
    }
}

SYSTEM_PROMPT = """You are a penetration testing expert who reads CVE and security advisory
descriptions and extracts concrete, runnable HTTP probe specifications.

For each advisory provided, determine:
1. Is this exploitable via an HTTP request to a web application? If not, skip it.
2. What is the vulnerability family? (sqli, xss, auth_bypass, idor, path_traversal, ssrf, rce, dos, jwt)
3. What is the specific payload or technique described?
4. Where is the payload injected? (query param, request body, header, path, cookie)
5. How do we verify the exploit succeeded vs was blocked?

RULES:
- Only extract probes that can be verified via HTTP request/response or DOM execution
- If the CVE is about memory corruption, kernel exploits, or local privilege escalation: skip it
- If the description is too vague to construct a specific payload: skip it, explain why
- Set extractable: false and skip probes you cannot construct specifically
- Set confidence: 0.0-1.0 based on how specific the CVE description is
  - 0.9+ = description includes exact payload or PoC
  - 0.6-0.9 = description clearly describes the vulnerable parameter and technique
  - 0.3-0.6 = technique is clear but payload must be guessed
  - below 0.3 = too vague, skip it
- For CISA KEV entries: these are actively exploited in the wild, boost confidence by 0.1
- id format: "{cve_id}-probe-{N}" e.g. "CVE-2023-22129-probe-01"
- cve_source: the CVE or GHSA ID this probe came from

Call extract_probes with all results. Do not output prose."""


async def extract_probes_from_advisories(
    advisories: list[RawAdvisory],
    stack: dict,
) -> list[Probe]:
    """
    Batch advisories into groups of 10 and call Cerebras once per batch.
    Returns list of Probe objects, filtered by extractable=True and confidence >= 0.4
    """
    if not advisories:
        return []

    # Batch into groups of 10 to stay within context limits
    batch_size = 10
    all_probes: list[Probe] = []

    for i in range(0, len(advisories), batch_size):
        batch = advisories[i:i + batch_size]
        probes = await _extract_batch(batch, stack)
        all_probes.extend(probes)

    return all_probes


async def _extract_batch(
    batch: list[RawAdvisory],
    stack: dict,
) -> list[Probe]:
    # Build the user message
    advisory_text = "\n\n".join([
        f"--- {adv.source.upper()} Advisory ---\n"
        f"ID: {adv.id}\n"
        f"Severity: {adv.severity} (CVSS: {adv.cvss_score or 'N/A'})\n"
        f"Affected packages: {', '.join(adv.affected_packages)}\n"
        f"Affected versions: {', '.join(adv.affected_versions) or 'see description'}\n"
        f"Published: {adv.published}\n"
        f"Description:\n{adv.description}\n"
        f"References: {', '.join(adv.references[:3])}"
        for adv in batch
    ])

    stack_context = (
        f"Target stack: {stack.get('framework', 'unknown')} {stack.get('framework_version', '')} "
        f"| {stack.get('language', 'unknown')} {stack.get('runtime_version', '')} "
        f"| Packages: {', '.join(f'{k}@{v}' for k, v in stack.get('packages', {}).items())}"
    )

    user_content, _ = scrub_prompt_chunk(
        f"Stack context: {stack_context}\n\n"
        f"Extract probes from these {len(batch)} advisories:\n\n{advisory_text}"
    )

    try:
        response = await call_llm(
            messages=[{"role": "user", "content": user_content}],
            system=SYSTEM_PROMPT,
            tools=[EXTRACT_PROBES_TOOL],
            tool_choice={"type": "function", "function": {"name": "extract_probes"}},
            max_tokens=4096,
        )
        result = extract_tool_call(response)
    except Exception:
        return []

    probes = []
    for p in result.get("probes", []):
        if not p.get("extractable", False):
            continue
        if p.get("confidence", 0) < 0.4:
            continue
        try:
            probe = Probe(
                id=p["id"],
                description=p["description"],
                family=p["family"],
                payload=p["payload"],
                method=p.get("method", "GET"),
                inject_in=p.get("inject_in", "query"),
                param_name=p.get("param_name", ""),
                verification_type=p.get("verification_type", "status_code"),
                expected_status=p.get("expected_status"),
                blocked_if_body_contains=p.get("blocked_if_body_contains"),
                time_delay_threshold_ms=p.get("time_delay_threshold_ms"),
                expected_blocked=True,
            )
            probes.append(probe)
        except Exception:
            continue

    return probes
