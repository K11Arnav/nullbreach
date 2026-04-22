"""
tools/semgrep_runner.py — Session 5: Semgrep Tool Wrapper

Fast, rule-based SAST. Returns typed SemgrepFinding objects.
"""

from __future__ import annotations

import json
import logging
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from schemas.agent_outputs import SemgrepFinding, Severity

logger = logging.getLogger(__name__)

# Map Semgrep severity to our enum
SEVERITY_MAP = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "CRITICAL": Severity.CRITICAL,
}


def run_semgrep(
    path: str,
    config: str = "auto",
    rules_path: Optional[str] = None,
    timeout: int = 300,
    max_target_bytes: int = 5_000_000,
) -> list[SemgrepFinding]:
    """
    Run Semgrep on the target path and return typed findings.
    
    Args:
        path: Directory or file to scan
        config: Semgrep config ('auto', 'p/security-audit', etc.)
        rules_path: Optional path to custom rules YAML
        timeout: Max seconds for the scan
        max_target_bytes: Skip files larger than this
    
    Returns:
        List of SemgrepFinding objects
    """
    cmd = [
        "semgrep",
        "--json",
        "--no-git-ignore",
        f"--timeout={timeout}",
        f"--max-target-bytes={max_target_bytes}",
    ]
    
    if rules_path:
        cmd.extend(["--config", rules_path])
    else:
        cmd.extend(["--config", config])
    
    cmd.append(str(path))
    
    logger.info("Running Semgrep: %s", " ".join(cmd[:6]))
    
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout + 30,
        )
    except FileNotFoundError:
        logger.error(
            "Semgrep not found. Install with: pip install semgrep"
        )
        return []
    except subprocess.TimeoutExpired:
        logger.error("Semgrep timed out after %ds", timeout)
        return []
    
    if result.returncode not in (0, 1):
        logger.warning("Semgrep error (rc=%d): %s", result.returncode, result.stderr[:500])
    
    try:
        output = json.loads(result.stdout)
    except json.JSONDecodeError:
        logger.error("Failed to parse Semgrep output")
        return []
    
    findings: list[SemgrepFinding] = []
    
    for item in output.get("results", []):
        severity_raw = item.get("extra", {}).get("severity", "WARNING")
        severity = SEVERITY_MAP.get(severity_raw.upper(), Severity.MEDIUM)
        
        metadata = item.get("extra", {}).get("metadata", {})
        cwe_list = metadata.get("cwe", [])
        cwe = cwe_list[0] if cwe_list else None
        
        owasp_list = metadata.get("owasp", [])
        owasp = owasp_list[0] if owasp_list else None
        
        # Get code snippet
        snippet = ""
        lines = item.get("extra", {}).get("lines", "")
        if lines:
            snippet = lines[:500]
        
        finding = SemgrepFinding(
            rule_id=item.get("check_id", "unknown"),
            file=item.get("path", ""),
            line=item.get("start", {}).get("line", 0),
            end_line=item.get("end", {}).get("line"),
            message=item.get("extra", {}).get("message", ""),
            severity=severity,
            snippet=snippet,
            cwe=cwe,
            owasp=owasp,
            metadata=metadata,
        )
        findings.append(finding)
    
    logger.info("Semgrep found %d findings", len(findings))
    return findings
