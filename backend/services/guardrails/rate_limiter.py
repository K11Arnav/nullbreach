"""
guardrails/rate_limiter.py — Session 16: Token Bucket Rate Limiter

Proper rate limiting for external API calls (NVD, OSV).
Uses a token bucket algorithm — not just try/catch with sleep.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Optional

logger = logging.getLogger(__name__)


class TokenBucketRateLimiter:
    """
    Token bucket rate limiter for external API calls.

    Thread-safe. Blocks the caller until a token is available.

    Args:
        rate: Maximum requests per second
        burst: Maximum burst size (bucket capacity)
        name: Identifier for logging
    """

    def __init__(
        self,
        rate: float,
        burst: int = 1,
        name: str = "default",
    ):
        self.rate = rate
        self.burst = burst
        self.name = name

        self._tokens = float(burst)
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()

        # Metrics
        self._total_requests = 0
        self._total_waits = 0
        self._total_wait_seconds = 0.0

    def acquire(self, timeout: Optional[float] = 60.0) -> bool:
        """
        Acquire a token. Blocks until available or timeout.

        Args:
            timeout: Maximum time to wait (seconds). None = no timeout.

        Returns:
            True if token acquired, False on timeout.
        """
        deadline = time.monotonic() + timeout if timeout else None

        while True:
            with self._lock:
                self._refill()

                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    self._total_requests += 1
                    return True

                # Calculate wait time for next token
                wait_time = (1.0 - self._tokens) / self.rate

            # Check deadline
            if deadline and time.monotonic() + wait_time > deadline:
                logger.warning(
                    "[%s] Rate limiter timeout after %.1fs",
                    self.name, timeout or 0,
                )
                return False

            # Wait for next token
            self._total_waits += 1
            self._total_wait_seconds += wait_time
            logger.debug(
                "[%s] Rate limited — waiting %.2fs",
                self.name, wait_time,
            )
            time.sleep(wait_time)

    def _refill(self) -> None:
        """Refill tokens based on elapsed time."""
        now = time.monotonic()
        elapsed = now - self._last_refill
        self._last_refill = now

        self._tokens = min(
            float(self.burst),
            self._tokens + elapsed * self.rate,
        )

    @property
    def stats(self) -> dict[str, float]:
        """Return rate limiter statistics."""
        return {
            "total_requests": self._total_requests,
            "total_waits": self._total_waits,
            "total_wait_seconds": round(self._total_wait_seconds, 2),
            "avg_wait_seconds": (
                round(self._total_wait_seconds / self._total_waits, 3)
                if self._total_waits > 0 else 0.0
            ),
        }


# ─────────────────────────────────────────────────────────────
# Pre-configured limiters for external APIs
# ─────────────────────────────────────────────────────────────

# NVD: 5 requests per 30s without API key, 50 per 30s with key
NVD_LIMITER = TokenBucketRateLimiter(
    rate=5.0 / 30.0,  # ~0.167 req/s
    burst=2,
    name="NVD",
)

# NVD with API key
NVD_LIMITER_KEYED = TokenBucketRateLimiter(
    rate=50.0 / 30.0,  # ~1.67 req/s
    burst=5,
    name="NVD-keyed",
)

# OSV: generous limits, but still rate-limit defensively
OSV_LIMITER = TokenBucketRateLimiter(
    rate=10.0,   # 10 req/s
    burst=20,
    name="OSV",
)

# Anthropic: respect API limits
ANTHROPIC_LIMITER = TokenBucketRateLimiter(
    rate=4.0,   # 4 req/s (conservative)
    burst=8,
    name="Anthropic",
)


def get_nvd_limiter(has_api_key: bool = False) -> TokenBucketRateLimiter:
    """Get the appropriate NVD rate limiter."""
    return NVD_LIMITER_KEYED if has_api_key else NVD_LIMITER
