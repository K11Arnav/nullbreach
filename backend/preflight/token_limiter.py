"""
preflight/token_limiter.py — Token Budget Manager

Manages per-file and per-prompt token budgets to prevent
context overflow when feeding code to Claude.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class TokenBudget:
    """Tracks token spend across files in a prompt context."""
    max_tokens_total: int = 100_000
    max_tokens_per_file: int = 8_000
    spent: int = 0
    file_allocations: dict[str, int] = field(default_factory=dict)
    
    @property
    def remaining(self) -> int:
        return max(0, self.max_tokens_total - self.spent)
    
    def can_afford(self, tokens: int) -> bool:
        return tokens <= self.remaining
    
    def allocate(self, file: str, tokens: int) -> int:
        """
        Allocate tokens for a file. Returns actually allocated count
        (may be less than requested if budget is tight).
        """
        available = min(tokens, self.max_tokens_per_file, self.remaining)
        self.file_allocations[file] = available
        self.spent += available
        return available
    
    def summary(self) -> dict:
        return {
            "total_budget": self.max_tokens_total,
            "spent": self.spent,
            "remaining": self.remaining,
            "files": len(self.file_allocations),
        }


def estimate_tokens(text: str) -> int:
    """
    Estimate token count. Uses tiktoken if available,
    falls back to char/4 heuristic.
    """
    try:
        import tiktoken
        enc = tiktoken.get_encoding("cl100k_base")
        return len(enc.encode(text))
    except ImportError:
        return len(text) // 4


def chunk_for_prompt(
    content: str,
    max_tokens: int,
    file_name: str = "",
) -> list[str]:
    """
    Split content into prompt-safe chunks, each within max_tokens.
    Tries to split on logical boundaries (functions, classes).
    """
    estimated = estimate_tokens(content)
    if estimated <= max_tokens:
        return [content]
    
    # Try splitting on double newlines (paragraph/function boundaries)
    chunks: list[str] = []
    current_chunk: list[str] = []
    current_tokens = 0
    
    for line in content.splitlines(keepends=True):
        line_tokens = estimate_tokens(line)
        
        if current_tokens + line_tokens > max_tokens and current_chunk:
            chunks.append("".join(current_chunk))
            current_chunk = []
            current_tokens = 0
        
        current_chunk.append(line)
        current_tokens += line_tokens
    
    if current_chunk:
        chunks.append("".join(current_chunk))
    
    # Add chunk metadata
    if len(chunks) > 1:
        labeled = []
        for i, chunk in enumerate(chunks):
            header = (
                f"# [CHUNK {i + 1}/{len(chunks)}]"
                f"{f' File: {file_name}' if file_name else ''}\n"
            )
            labeled.append(header + chunk)
        return labeled
    
    return chunks
