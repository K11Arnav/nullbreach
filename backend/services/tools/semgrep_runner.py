"""
tools/semgrep_runner.py — Session 5: Semgrep Tool Wrapper

Fast, rule-based SAST. Returns typed SemgrepFinding objects.
"""

from __future__ import annotations

import json
import logging
import subprocess
import tempfile
import os
from pathlib import Path
from typing import Optional

from backend.models.agent_outputs import SemgrepFinding, Severity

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
    # Use source root, not repo root (handles nested repos)
    try:
        from backend.agents.agent1_context_intel import find_actual_source_root

        source_root = find_actual_source_root(path)
    except Exception:
        source_root = str(path)

    configs_to_try = [config] if rules_path else ["p/python", "p/security-audit", "auto"]
    last_stderr = ""
    output = None

    # Resolve absolute path to semgrep if in a venv
    semgrep_path = "semgrep"
    venv_bin = Path(os.getcwd()) / "venv" / "bin" / "semgrep"
    if venv_bin.exists():
        semgrep_path = str(venv_bin)

    for cfg in configs_to_try:
        cmd = [
            semgrep_path,
            "--config",
            rules_path or cfg,
            "--json",
            "--quiet",
            "--no-git-ignore",
            f"--timeout=30",
            f"--max-target-bytes={max_target_bytes}",
            str(source_root),
        ]

        logger.info("Running Semgrep: %s", " ".join(cmd[:6]))

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=60,
            )
        except FileNotFoundError:
            logger.error("Semgrep not found. Install with: pip install semgrep")
            return []
        except subprocess.TimeoutExpired:
            logger.warning("Semgrep timed out (config=%s)", cfg)
            continue

        if result.returncode not in (0, 1):
            last_stderr = (result.stderr or "")[:500]
            logger.warning("Semgrep error (config=%s rc=%d): %s", cfg, result.returncode, last_stderr)

        try:
            output = json.loads(result.stdout or "{}")
        except json.JSONDecodeError:
            logger.warning("Failed to parse Semgrep output (config=%s)", cfg)
            continue

        results = output.get("results", [])
        if results or cfg == "auto" or rules_path:
            break

    if output is None:
        if last_stderr:
            logger.warning("Semgrep failed: %s", last_stderr)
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
