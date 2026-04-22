"""
preflight/secret_scrubber.py — Session 3: Secret Scrubber

Secret scrubbing happens in TWO places:
  1. At ingestion (whole files) — scrub_file()
  2. Per-prompt-chunk before LLM call — scrub_prompt_chunk()

Uses detect-secrets as the detection engine.
Every redaction is logged — if secrets are found, that appears in the final report.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from schemas.agent_outputs import ScrubResult

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────
# Built-in Regex Patterns (fallback if detect-secrets unavailable)
# ─────────────────────────────────────────────────────────────

SECRET_PATTERNS = {
    "aws_access_key": re.compile(
        r"(?:AKIA|ASIA)[0-9A-Z]{16}", re.I
    ),
    "aws_secret_key": re.compile(
        r"(?:aws_secret_access_key|secret_key)\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})",
        re.I,
    ),
    "generic_api_key": re.compile(
        r"(?:api[_-]?key|apikey|api_secret|access_token|auth_token|secret_token)"
        r"\s*[=:]\s*['\"]?([A-Za-z0-9_\-]{20,})",
        re.I,
    ),
    "github_token": re.compile(
        r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}"
    ),
    "private_key_header": re.compile(
        r"-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----"
    ),
    "generic_password": re.compile(
        r"(?:password|passwd|pwd)\s*[=:]\s*['\"]([^'\"]{8,})['\"]", re.I
    ),
    "database_url": re.compile(
        r"(?:postgres|mysql|mongodb|redis)://[^\s'\"]+:[^\s'\"]+@[^\s'\"]+",
        re.I,
    ),
    "jwt_token": re.compile(
        r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
    ),
    "slack_token": re.compile(
        r"xox[baprs]-[0-9A-Za-z\-]{10,}"
    ),
    "stripe_key": re.compile(
        r"(?:sk|pk)_(?:test|live)_[0-9A-Za-z]{24,}"
    ),
    "generic_secret_assignment": re.compile(
        r"(?:secret|token|credential|auth)\s*[=:]\s*['\"]([^'\"]{16,})['\"]",
        re.I,
    ),
}

# Redaction placeholder format
REDACTION_TEMPLATE = "[REDACTED:{type}:{hash}]"


@dataclass
class RedactionLog:
    """Tracks all redactions across a scan for the final report."""
    entries: list[dict] = field(default_factory=list)
    total_count: int = 0
    
    def add(self, file: str, secret_type: str, line: Optional[int] = None) -> None:
        self.entries.append({
            "file": file,
            "type": secret_type,
            "line": line,
        })
        self.total_count += 1
    
    def summary(self) -> dict:
        types = {}
        for entry in self.entries:
            t = entry["type"]
            types[t] = types.get(t, 0) + 1
        return {
            "total_redactions": self.total_count,
            "by_type": types,
            "files_affected": len(set(e["file"] for e in self.entries)),
        }


# Module-level redaction log (shared across a scan)
_redaction_log = RedactionLog()


def get_redaction_log() -> RedactionLog:
    """Get the current redaction log."""
    return _redaction_log


def reset_redaction_log() -> None:
    """Reset the redaction log (call at the start of each scan)."""
    global _redaction_log
    _redaction_log = RedactionLog()


# ─────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────

def scrub_file(
    content: str,
    file_path: str = "<unknown>",
    use_detect_secrets: bool = True,
) -> ScrubResult:
    """
    Full file-level scrubbing at ingestion time.
    
    Uses detect-secrets first (if available), then falls back to
    built-in regex patterns.
    
    Returns:
        ScrubResult with scrubbed content and list of redaction types.
    """
    redactions: list[str] = []
    scrubbed = content
    
    # Try detect-secrets first
    if use_detect_secrets:
        ds_result = _scrub_with_detect_secrets(content, file_path)
        if ds_result is not None:
            scrubbed, ds_redactions = ds_result
            redactions.extend(ds_redactions)
    
    # Always run regex patterns (catches things detect-secrets might miss)
    scrubbed, regex_redactions = _scrub_with_regex(scrubbed, file_path)
    redactions.extend(regex_redactions)
    
    # Deduplicate
    redactions = list(dict.fromkeys(redactions))
    
    return ScrubResult(
        content=scrubbed,
        redactions=redactions,
        redaction_count=len(redactions),
    )


def scrub_prompt_chunk(
    chunk: str,
    context: str = "<prompt_chunk>",
) -> ScrubResult:
    """
    Lighter-weight scrubbing for every string before it enters an LLM prompt.
    
    This runs on EVERY piece of text sent to Claude — it catches secrets
    in imported config snippets that get inlined into code analysis.
    Skips detect-secrets (too slow for per-chunk) and uses regex only.
    """
    scrubbed, redactions = _scrub_with_regex(chunk, context)
    
    return ScrubResult(
        content=scrubbed,
        redactions=redactions,
        redaction_count=len(redactions),
    )


def scrub_directory(
    repo_path: str,
    use_detect_secrets: bool = True,
) -> dict:
    """
    Scrub all text files in a directory. Modifies files in place.
    Returns summary of redactions.
    """
    path = Path(repo_path)
    total = 0
    files_scrubbed = 0
    
    for file_path in sorted(path.rglob("*")):
        if not file_path.is_file():
            continue
        
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except (OSError, PermissionError):
            continue
        
        result = scrub_file(
            content,
            str(file_path.relative_to(path)),
            use_detect_secrets=use_detect_secrets,
        )
        
        if result.redaction_count > 0:
            file_path.write_text(result.content, encoding="utf-8")
            total += result.redaction_count
            files_scrubbed += 1
            logger.info(
                "Scrubbed %d secrets from %s: %s",
                result.redaction_count,
                file_path.relative_to(path),
                result.redactions,
            )
    
    return {
        "total_redactions": total,
        "files_scrubbed": files_scrubbed,
    }


# ─────────────────────────────────────────────────────────────
# detect-secrets Integration
# ─────────────────────────────────────────────────────────────

def _scrub_with_detect_secrets(
    content: str, file_path: str
) -> Optional[tuple[str, list[str]]]:
    """
    Use detect-secrets to find secrets in content.
    Returns None if detect-secrets is not installed.
    """
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False
        ) as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        
        result = subprocess.run(
            [
                "detect-secrets", "scan",
                "--list-all-plugins",
            ],
            capture_output=True, text=True, timeout=10,
        )
        
        if result.returncode != 0 and "No such file" in result.stderr:
            logger.debug("detect-secrets not installed, using regex fallback")
            return None
        
        # Scan the temp file
        result = subprocess.run(
            [
                "detect-secrets", "scan",
                tmp_path,
            ],
            capture_output=True, text=True, timeout=30,
        )
        
        if result.returncode != 0:
            logger.warning(
                "detect-secrets scan failed: %s", result.stderr[:200]
            )
            return None
        
        try:
            scan_results = json.loads(result.stdout)
        except json.JSONDecodeError:
            return None
        
        findings = scan_results.get("results", {}).get(tmp_path, [])
        if not findings:
            return (content, [])
        
        redactions = []
        lines = content.splitlines(True)
        
        for finding in findings:
            line_num = finding.get("line_number", 0) - 1
            secret_type = finding.get("type", "unknown")
            
            if 0 <= line_num < len(lines):
                line = lines[line_num]
                # Create a hash for traceability
                secret_hash = hashlib.sha256(
                    line.encode()
                ).hexdigest()[:8]
                
                placeholder = REDACTION_TEMPLATE.format(
                    type=secret_type, hash=secret_hash
                )
                
                # Redact the line (replace the detected value)
                lines[line_num] = _redact_line(
                    line, secret_type, secret_hash
                )
                redactions.append(secret_type)
                _redaction_log.add(file_path, secret_type, line_num + 1)
        
        return ("".join(lines), redactions)
    
    except FileNotFoundError:
        logger.debug("detect-secrets not found in PATH")
        return None
    except subprocess.TimeoutExpired:
        logger.warning("detect-secrets timed out")
        return None
    finally:
        try:
            Path(tmp_path).unlink(missing_ok=True)
        except Exception:
            pass


def _redact_line(line: str, secret_type: str, secret_hash: str) -> str:
    """Redact secretive values from a line while preserving structure."""
    placeholder = REDACTION_TEMPLATE.format(type=secret_type, hash=secret_hash)
    
    # Try to redact just the value part of key=value patterns
    kv_pattern = re.compile(
        r'([=:]\s*["\']?)([^"\'\s\n,;}{)]+)(["\']?\s*)', re.I
    )
    match = kv_pattern.search(line)
    if match:
        return line[:match.start(2)] + placeholder + line[match.end(2):]
    
    return placeholder + "\n"


# ─────────────────────────────────────────────────────────────
# Regex-based Scrubbing (fallback / supplement)
# ─────────────────────────────────────────────────────────────

def _scrub_with_regex(
    content: str, file_path: str
) -> tuple[str, list[str]]:
    """
    Regex-based secret detection. Always runs (even after detect-secrets)
    as a second layer of defense.
    """
    redactions: list[str] = []
    scrubbed = content
    
    for secret_type, pattern in SECRET_PATTERNS.items():
        matches = list(pattern.finditer(scrubbed))
        if not matches:
            continue
        
        for match in reversed(matches):
            # Don't re-redact already redacted content
            if "[REDACTED:" in match.group():
                continue
            
            secret_value = match.group()
            secret_hash = hashlib.sha256(
                secret_value.encode()
            ).hexdigest()[:8]
            
            placeholder = REDACTION_TEMPLATE.format(
                type=secret_type, hash=secret_hash
            )
            
            scrubbed = (
                scrubbed[:match.start()]
                + placeholder
                + scrubbed[match.end():]
            )
            
            if secret_type not in redactions:
                redactions.append(secret_type)
            
            _redaction_log.add(file_path, secret_type)
    
    return scrubbed, redactions
