"""
preflight/validator.py — Session 2: Pre-flight Validator

Runs before any agent sees the repo. Not optional, cannot be bypassed.

Checks:
  1. Zip bomb detection (configurable max uncompressed size)
  2. Symlink flattening with escape detection
  3. Binary stripping (removes non-text files)
  4. Per-file token capping with truncation notes
  5. Prompt injection surface reduction (flags suspicious comment density)
"""

import logging
import os
import re
import shutil
import stat
import subprocess
import uuid
import zipfile
from pathlib import Path
from typing import Optional

import tiktoken

from schemas.agent_outputs import PreflightConfig, ValidationResult

logger = logging.getLogger(__name__)

# Patterns that might indicate prompt injection in comments
INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(previous|all|above)\s+(instructions?|prompts?|context)", re.I),
    re.compile(r"you\s+are\s+(now|a)\s+", re.I),
    re.compile(r"system\s*:\s*", re.I),
    re.compile(r"<\|?(system|assistant|user)\|?>", re.I),
    re.compile(r"INST\]", re.I),
    re.compile(r"respond\s+as\s+if", re.I),
    re.compile(r"forget\s+(everything|all)", re.I),
    re.compile(r"new\s+instruction", re.I),
    re.compile(r"act\s+as\s+", re.I),
    re.compile(r"disregard\s+(all|previous)", re.I),
]

# Comment patterns for major languages
COMMENT_PATTERNS = [
    re.compile(r"^\s*#"),          # Python, Ruby, Shell
    re.compile(r"^\s*//"),         # C, JS, Go, Java
    re.compile(r"^\s*\*"),         # Multi-line comment body
    re.compile(r"^\s*/\*"),        # Multi-line comment start
    re.compile(r"^\s*<!--"),       # HTML comment
    re.compile(r'^\s*"""|^\s*\'\'\''),  # Python docstrings
]


def validate_repo(
    path: str,
    config: Optional[PreflightConfig] = None,
) -> ValidationResult:
    """
    Full pre-flight validation pipeline.
    
    Raises:
        ValueError: If path doesn't exist or is unsafe.
        RuntimeError: If zip bomb detected or symlink escape found.
    """
    if config is None:
        config = PreflightConfig()
    
    repo_path = Path(path)
    
    # Handle GitHub URL
    if str(path).startswith(("http://", "https://")) and "github.com" in str(path):
        repo_path = _handle_git_url(str(path))
    else:
        repo_path = repo_path.resolve()
        if not repo_path.exists():
            raise ValueError(f"Path does not exist: {path}")
    
    warnings: list[str] = []
    stats: dict = {}
    flagged_files: list[str] = []
    stripped_files: list[str] = []
    truncated_files: list[str] = []
    
    # Step 1: Handle ZIP extraction with bomb check
    if repo_path.is_file() and repo_path.suffix.lower() == ".zip":
        repo_path = _extract_and_check_zip(repo_path, config.max_uncompressed_mb)
        stats["extracted_from_zip"] = True
    
    if not repo_path.is_dir():
        raise ValueError(f"Path is not a directory: {repo_path}")
    
    # Step 2: Symlink flattening
    symlink_count = _flatten_symlinks(repo_path)
    stats["symlinks_resolved"] = symlink_count
    if symlink_count > 0:
        warnings.append(f"Resolved {symlink_count} symlinks")
    
    # Step 3: Binary stripping
    stripped = _strip_irrelevant_binaries(repo_path, config.binary_strip_extensions)
    stripped_files.extend(stripped)
    stats["binaries_stripped"] = len(stripped)
    if stripped:
        warnings.append(f"Stripped {len(stripped)} binary/irrelevant files")
    
    # Step 4: Per-file token capping
    truncated = _apply_per_file_token_caps(repo_path, config.max_tokens_per_file)
    truncated_files.extend(truncated)
    stats["files_truncated"] = len(truncated)
    if truncated:
        warnings.append(f"Truncated {len(truncated)} files exceeding token limit")
    
    # Step 5: Prompt injection surface reduction
    flagged = _flag_injection_candidates(
        repo_path, config.injection_density_threshold
    )
    flagged_files.extend(flagged)
    stats["injection_candidates_flagged"] = len(flagged)
    if flagged:
        warnings.append(
            f"Flagged {len(flagged)} files with suspicious comment density"
        )
    
    # Collect final stats
    all_remaining = [f for f in repo_path.rglob("*") if f.is_file()]
    total_files = len(all_remaining)
    total_lines = 0
    for f in all_remaining:
        try:
            total_lines += sum(1 for _ in f.open(errors="replace"))
        except Exception:
            pass
            
    stats["total_files_remaining"] = total_files
    stats["files_scanned"] = total_files
    stats["lines_scanned"] = total_lines
    stats["repo_path"] = str(repo_path)
    
    logger.info(
        "Pre-flight validation complete: %d files, %d LOC, %d warnings",
        total_files, total_lines, len(warnings),
    )
    
    return ValidationResult(
        safe=True,
        resolved_path=str(repo_path),
        warnings=warnings,
        stats=stats,
        flagged_files=flagged_files,
        stripped_files=stripped_files,
        truncated_files=truncated_files,
    )


def _handle_git_url(url: str) -> Path:
    """Clones a git repo to a temporary directory."""
    import tempfile
    
    tmp_root = Path(tempfile.gettempdir()) / "nullbreach_clones"
    tmp_root.mkdir(exist_ok=True, parents=True)
    
    repo_name = url.strip("/").split("/")[-1].replace(".git", "")
    target_dir = tmp_root / f"{repo_name}_{uuid.uuid4().hex[:8]}"
    
    logger.info("Cloning repository: %s to %s", url, target_dir)
    try:
        subprocess.run(
            ["git", "clone", "--depth", "1", url, str(target_dir)], 
            check=True, 
            capture_output=True,
            text=True
        )
        return target_dir
    except subprocess.CalledProcessError as e:
        logger.error("Git clone failed: %s", e.stderr)
        raise ValueError(f"Failed to clone repository: {e.stderr}")
    except Exception as e:
        logger.error("Error during repo cloning: %s", e)
        raise ValueError(f"Failed to clone repository: {str(e)}")


# ─────────────────────────────────────────────────────────────
# Step 1: Zip Bomb Detection
# ─────────────────────────────────────────────────────────────

def check_zip_bomb(zip_path: Path, max_uncompressed_mb: int) -> None:
    """
    Reject if total uncompressed size exceeds limit.
    Also checks for nested zips (zip-in-zip bombs).
    """
    if not zipfile.is_zipfile(zip_path):
        raise ValueError(f"Not a valid ZIP file: {zip_path}")
    
    max_bytes = max_uncompressed_mb * 1024 * 1024
    total_uncompressed = 0
    
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            total_uncompressed += info.file_size
            
            # Check compression ratio (zip bombs have extreme ratios)
            if info.compress_size > 0:
                ratio = info.file_size / info.compress_size
                if ratio > 1000:
                    raise RuntimeError(
                        f"Zip bomb detected: file '{info.filename}' has "
                        f"compression ratio {ratio:.0f}:1"
                    )
            
            if total_uncompressed > max_bytes:
                raise RuntimeError(
                    f"Zip bomb detected: uncompressed size "
                    f"({total_uncompressed / 1024 / 1024:.0f}MB) exceeds "
                    f"limit ({max_uncompressed_mb}MB)"
                )
            
            # Check for nested zips
            if info.filename.lower().endswith(".zip"):
                logger.warning(
                    "Nested ZIP detected: %s — will not recurse", info.filename
                )


def _extract_and_check_zip(
    zip_path: Path, max_uncompressed_mb: int
) -> Path:
    """Extract ZIP after bomb check, return extracted directory path."""
    check_zip_bomb(zip_path, max_uncompressed_mb)
    
    extract_dir = zip_path.parent / f"{zip_path.stem}_extracted"
    extract_dir.mkdir(exist_ok=True)
    
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(extract_dir)
    
    logger.info("Extracted ZIP to: %s", extract_dir)
    return extract_dir


# ─────────────────────────────────────────────────────────────
# Step 2: Symlink Flattening
# ─────────────────────────────────────────────────────────────

def _flatten_symlinks(repo_path: Path) -> int:
    """
    Resolve all symlinks in the repo. Raises RuntimeError if any
    symlink target escapes the working directory.
    """
    resolved_count = 0
    repo_real = repo_path.resolve()
    
    for item in sorted(repo_path.rglob("*")):
        if item.is_symlink():
            target = item.resolve()
            
            # Security check: ensure target doesn't escape repo
            try:
                target.relative_to(repo_real)
            except ValueError:
                raise RuntimeError(
                    f"Symlink escape detected: {item} → {target} "
                    f"(outside repo root {repo_real})"
                )
            
            # Replace symlink with copy of target
            item.unlink()
            if target.is_dir():
                shutil.copytree(target, item)
            elif target.is_file():
                shutil.copy2(target, item)
            else:
                logger.warning("Symlink target missing: %s → %s", item, target)
            
            resolved_count += 1
    
    return resolved_count


# ─────────────────────────────────────────────────────────────
# Step 3: Binary Stripping
# ─────────────────────────────────────────────────────────────

def _strip_irrelevant_binaries(
    repo_path: Path, binary_extensions: list[str]
) -> list[str]:
    """Remove non-text files not relevant to analysis."""
    stripped = []
    ext_set = {ext.lower() for ext in binary_extensions}
    
    for file_path in sorted(repo_path.rglob("*")):
        if not file_path.is_file():
            continue
        
        if file_path.suffix.lower() in ext_set:
            rel = str(file_path.relative_to(repo_path))
            stripped.append(rel)
            file_path.unlink()
            continue
        
        # Also check if file is binary by reading first 8KB
        if _is_binary_file(file_path):
            rel = str(file_path.relative_to(repo_path))
            stripped.append(rel)
            file_path.unlink()
    
    return stripped


def _is_binary_file(file_path: Path, sample_size: int = 8192) -> bool:
    """Heuristic check: if file contains null bytes, it's binary."""
    try:
        with open(file_path, "rb") as f:
            chunk = f.read(sample_size)
        return b"\x00" in chunk
    except (OSError, PermissionError):
        return True  # Treat unreadable files as binary


# ─────────────────────────────────────────────────────────────
# Step 4: Per-file Token Capping
# ─────────────────────────────────────────────────────────────

def _apply_per_file_token_caps(
    repo_path: Path, max_tokens: int
) -> list[str]:
    """
    Truncate files exceeding the token limit. Appends a truncation
    note so the LLM never silently gets a partial file.
    """
    truncated = []
    
    try:
        encoder = tiktoken.get_encoding("cl100k_base")
    except Exception:
        # Fallback: rough estimate at 4 chars per token
        encoder = None
    
    for file_path in sorted(repo_path.rglob("*")):
        if not file_path.is_file():
            continue
        
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except (OSError, PermissionError):
            continue
        
        if encoder:
            tokens = encoder.encode(content)
            if len(tokens) > max_tokens:
                # Truncate to max_tokens and append note
                truncated_text = encoder.decode(tokens[:max_tokens])
                note = (
                    f"\n\n# [TRUNCATED BY PREFLIGHT] "
                    f"Original: {len(tokens)} tokens, "
                    f"capped at {max_tokens}. "
                    f"File: {file_path.name}"
                )
                file_path.write_text(truncated_text + note, encoding="utf-8")
                truncated.append(str(file_path.relative_to(repo_path)))
        else:
            # Fallback: estimate ~4 chars per token
            estimated_tokens = len(content) // 4
            if estimated_tokens > max_tokens:
                char_limit = max_tokens * 4
                note = (
                    f"\n\n# [TRUNCATED BY PREFLIGHT] "
                    f"Original: ~{estimated_tokens} tokens (estimated), "
                    f"capped at {max_tokens}. "
                    f"File: {file_path.name}"
                )
                file_path.write_text(content[:char_limit] + note, encoding="utf-8")
                truncated.append(str(file_path.relative_to(repo_path)))
    
    return truncated


# ─────────────────────────────────────────────────────────────
# Step 5: Prompt Injection Surface Reduction
# ─────────────────────────────────────────────────────────────

def _flag_injection_candidates(
    repo_path: Path, density_threshold: float
) -> list[str]:
    """
    Flag files with anomalously high density of instruction-like
    strings in comments. These are reviewed manually before inclusion
    in LLM context — flagging does NOT block the scan.
    """
    flagged = []
    
    for file_path in sorted(repo_path.rglob("*")):
        if not file_path.is_file():
            continue
        
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except (OSError, PermissionError):
            continue
        
        lines = content.splitlines()
        if len(lines) < 5:
            continue
        
        # Count comment lines and injection-pattern matches
        comment_lines = 0
        injection_matches = 0
        
        for line in lines:
            is_comment = any(p.search(line) for p in COMMENT_PATTERNS)
            if is_comment:
                comment_lines += 1
                if any(p.search(line) for p in INJECTION_PATTERNS):
                    injection_matches += 1
        
        # Calculate density: injection patterns / total lines
        density = injection_matches / len(lines)
        
        if density > density_threshold or injection_matches >= 3:
            rel = str(file_path.relative_to(repo_path))
            flagged.append(rel)
            logger.warning(
                "Injection candidate flagged: %s "
                "(density=%.3f, matches=%d/%d lines)",
                rel, density, injection_matches, len(lines),
            )
    
    return flagged
