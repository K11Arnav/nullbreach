"""
tools/codeql_runner.py — Session 5: CodeQL Tool Wrapper

Multi-file taint-flow analysis. Significantly slower than Semgrep.
Designed to run asynchronously and merge results when ready.
Returns typed CodeQLFinding objects.
"""

from __future__ import annotations

import asyncio
import json
import logging
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from backend.models.agent_outputs import CodeQLFinding, DataFlowNode, Severity

logger = logging.getLogger(__name__)

SEVERITY_MAP = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "recommendation": Severity.INFO,
}

# Supported languages and their CodeQL packs
LANGUAGE_PACKS = {
    "python": "codeql/python-queries",
    "javascript": "codeql/javascript-queries",
    "typescript": "codeql/javascript-queries",
    "java": "codeql/java-queries",
    "go": "codeql/go-queries",
    "ruby": "codeql/ruby-queries",
    "cpp": "codeql/cpp-queries",
    "csharp": "codeql/csharp-queries",
}


def run_codeql(
    path: str,
    language: str,
    timeout: int = 600,
    query_suite: str = "security-extended",
) -> list[CodeQLFinding]:
    """
    Run CodeQL analysis synchronously on the target path.
    
    For async execution, use run_codeql_async() instead.
    
    Args:
        path: Source code directory
        language: Programming language (python, javascript, etc.)
        timeout: Max seconds for the analysis
        query_suite: CodeQL query suite to use
    
    Returns:
        List of CodeQLFinding objects
    """
    lang = language.lower()
    if lang not in LANGUAGE_PACKS:
        logger.error(
            "Unsupported language for CodeQL: %s. Supported: %s",
            lang, list(LANGUAGE_PACKS.keys()),
        )
        return []
    
    try:
        return _run_codeql_pipeline(path, lang, timeout, query_suite)
    except FileNotFoundError:
        logger.error(
            "CodeQL CLI not found. "
            "Install from: https://github.com/github/codeql-cli-binaries"
        )
        return []
    except subprocess.TimeoutExpired:
        logger.error("CodeQL timed out after %ds", timeout)
        return []
    except Exception as e:
        logger.error("CodeQL failed: %s", str(e)[:500])
        return []


async def run_codeql_async(
    path: str,
    language: str,
    timeout: int = 600,
    query_suite: str = "security-extended",
) -> list[CodeQLFinding]:
    """
    Run CodeQL asynchronously.
    
    This wraps the synchronous run in a thread pool so it doesn't
    block the pipeline while other tools (Semgrep, Bandit) run.
    """
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        None,
        run_codeql,
        path,
        language,
        timeout,
        query_suite,
    )


def _run_codeql_pipeline(
    path: str,
    language: str,
    timeout: int,
    query_suite: str,
) -> list[CodeQLFinding]:
    """Internal: full CodeQL pipeline (create DB → analyze → parse)."""
    with tempfile.TemporaryDirectory(prefix="codeql_") as tmp_dir:
        db_path = Path(tmp_dir) / "codeql-db"
        results_path = Path(tmp_dir) / "results.sarif"
        
        # Step 1: Create CodeQL database
        logger.info("Creating CodeQL database for %s (%s)...", path, language)
        subprocess.run(
            [
                "codeql", "database", "create",
                str(db_path),
                f"--language={language}",
                f"--source-root={path}",
                "--overwrite",
            ],
            capture_output=True,
            text=True,
            timeout=timeout // 2,
            check=True,
        )
        
        # Step 2: Run analysis
        logger.info("Running CodeQL analysis...")
        pack = LANGUAGE_PACKS[language]
        subprocess.run(
            [
                "codeql", "database", "analyze",
                str(db_path),
                f"{pack}:{query_suite}.qls",
                "--format=sarifv2.1.0",
                f"--output={results_path}",
                "--threads=0",  # Use all available threads
            ],
            capture_output=True,
            text=True,
            timeout=timeout // 2,
            check=True,
        )
        
        # Step 3: Parse SARIF results
        if not results_path.exists():
            logger.warning("No CodeQL results file generated")
            return []
        
        return _parse_sarif(results_path)


def _parse_sarif(sarif_path: Path) -> list[CodeQLFinding]:
    """Parse SARIF output into CodeQLFinding objects."""
    try:
        with open(sarif_path) as f:
            sarif = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        logger.error("Failed to parse SARIF: %s", e)
        return []
    
    findings: list[CodeQLFinding] = []
    
    for run in sarif.get("runs", []):
        for result in run.get("results", []):
            rule_id = result.get("ruleId", "unknown")
            message = result.get("message", {}).get("text", "")
            level = result.get("level", "warning")
            severity = SEVERITY_MAP.get(level, Severity.MEDIUM)
            
            # Primary location
            locations = result.get("locations", [])
            file = ""
            line = 0
            if locations:
                phys = locations[0].get("physicalLocation", {})
                art = phys.get("artifactLocation", {})
                file = art.get("uri", "")
                region = phys.get("region", {})
                line = region.get("startLine", 0)
            
            # Extract taint flow path
            source = None
            sink = None
            path_nodes: list[DataFlowNode] = []
            
            code_flows = result.get("codeFlows", [])
            if code_flows:
                thread_flows = code_flows[0].get("threadFlows", [])
                if thread_flows:
                    flow_locations = thread_flows[0].get("locations", [])
                    for i, fl in enumerate(flow_locations):
                        loc = fl.get("location", {})
                        phys = loc.get("physicalLocation", {})
                        art = phys.get("artifactLocation", {})
                        region = phys.get("region", {})
                        
                        node = DataFlowNode(
                            file=art.get("uri", ""),
                            line=region.get("startLine", 0),
                            expression=region.get("snippet", {}).get("text", ""),
                            node_type=(
                                "source" if i == 0
                                else "sink" if i == len(flow_locations) - 1
                                else "transform"
                            ),
                        )
                        path_nodes.append(node)
                    
                    if path_nodes:
                        source = path_nodes[0]
                        sink = path_nodes[-1]
            
            # Extract CWE
            cwe = None
            rule_props = result.get("properties", {})
            tags = rule_props.get("tags", [])
            for tag in tags:
                if tag.startswith("cwe-") or tag.startswith("CWE-"):
                    cwe = tag.upper()
                    break
            
            finding = CodeQLFinding(
                query_id=rule_id,
                file=file,
                line=line,
                message=message,
                severity=severity,
                source=source,
                sink=sink,
                path_nodes=path_nodes,
                cwe=cwe,
            )
            findings.append(finding)
    
    logger.info("CodeQL found %d findings", len(findings))
    return findings
