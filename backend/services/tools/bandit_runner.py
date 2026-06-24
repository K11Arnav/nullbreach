"""
tools/bandit_runner.py — Session 5: Bandit Tool Wrapper

Python-specific SAST. Returns typed BanditFinding objects.
"""

from __future__ import annotations

import json
import logging
import subprocess
import os
from pathlib import Path
from typing import Optional

from backend.models.agent_outputs import BanditFinding, Severity

logger = logging.getLogger(__name__)

SEVERITY_MAP = {
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


def run_bandit(
    path: str,
    severity_level: str = "low",
    confidence_level: str = "low",
    timeout: int = 120,
    exclude_dirs: Optional[list[str]] = None,
) -> list[BanditFinding]:
    """
    Run Bandit on the target path and return typed findings.
    
    Args:
        path: Directory or file to scan (Python code only)
        severity_level: Minimum severity to report (low/medium/high)
        confidence_level: Minimum confidence to report (low/medium/high)
        timeout: Max seconds for the scan
        exclude_dirs: Directories to exclude
    
    Returns:
        List of BanditFinding objects
    """
    # Use source root, not repo root (handles nested repos)
    try:
        from backend.agents.agent1_context_intel import find_actual_source_root

        source_root = find_actual_source_root(path)
    except Exception:
        source_root = str(path)

    # Resolve absolute path to bandit if in a venv
    bandit_path = "bandit"
    venv_bin = Path(os.getcwd()) / "venv" / "bin" / "bandit"
    if venv_bin.exists():
        bandit_path = str(venv_bin)

    cmd = [bandit_path, "-r", str(source_root), "-f", "json", "-q", "-ll"]  # -ll = medium/high only

    if exclude_dirs:
        cmd.extend(["-x", ",".join(exclude_dirs)])
    
    logger.info("Running Bandit: %s", " ".join(cmd[:6]))
    
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        logger.error("Bandit not found. Install with: pip install bandit")
        return []
    except subprocess.TimeoutExpired:
        logger.error("Bandit timed out after %ds", timeout)
        return []
    
    try:
        output = json.loads(result.stdout)
    except json.JSONDecodeError:
        logger.error("Failed to parse Bandit output: %s", result.stderr[:300])
        return []
    
    findings: list[BanditFinding] = []
    
    for item in output.get("results", []):
        severity = SEVERITY_MAP.get(
            item.get("issue_severity", "MEDIUM").upper(),
            Severity.MEDIUM,
        )
        
        # Extract CWE if present
        cwe = None
        issue_cwe = item.get("issue_cwe", {})
        if issue_cwe:
            cwe_id = issue_cwe.get("id", "")
            if cwe_id:
                cwe = f"CWE-{cwe_id}"
        
        finding = BanditFinding(
            test_id=item.get("test_id", ""),
            test_name=item.get("test_name", ""),
            file=item.get("filename", ""),
            line=item.get("line_number", 0),
            severity=severity,
            confidence=item.get("issue_confidence", "MEDIUM"),
            issue_text=item.get("issue_text", ""),
            snippet=item.get("code", "")[:500],
            cwe=cwe,
        )
        findings.append(finding)
    
    logger.info("Bandit found %d findings", len(findings))
    return findings
