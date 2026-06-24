"""
memory/attack_memory.py — Session 4: Enriched Attack Memory Store

Tracks failure class and infrastructure indicators so Agent 3 can
distinguish "not vulnerable" from "WAF blocked" — completely different
next strategies.

Supports Redis (prod) and SQLite (local dev) backends.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import time
import uuid
from abc import ABC, abstractmethod
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from backend.models.agent_outputs import (
    AttackAttempt,
    AttackResult,
    FailureClass,
)

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────
# Memory Store Interface
# ─────────────────────────────────────────────────────────────

class AttackMemoryStore(ABC):
    """Abstract interface for attack memory persistence."""
    
    @abstractmethod
    def record_attempt(self, scan_id: str, attempt: AttackAttempt) -> None:
        """Record a single attack attempt."""
        ...
    
    @abstractmethod
    def get_attempts(
        self,
        scan_id: str,
        attack_family: Optional[str] = None,
        target: Optional[str] = None,
        result: Optional[AttackResult] = None,
    ) -> list[AttackAttempt]:
        """Query attempts with optional filters."""
        ...
    
    @abstractmethod
    def get_family_stats(self, scan_id: str) -> dict[str, dict]:
        """
        Get per-family statistics for memory-weighted planning.
        
        Returns:
            {
                "sqli": {
                    "total": 5,
                    "successes": 1,
                    "failures": 4,
                    "failure_classes": {"infra_blocked": 3, "not_vulnerable": 1},
                    "penalty_score": 0.6,
                },
                ...
            }
        """
        ...
    
    @abstractmethod
    def get_infra_indicators(self, scan_id: str) -> list[str]:
        """Get all unique infrastructure indicators seen during a scan."""
        ...
    
    @abstractmethod
    def compute_family_penalty(
        self, scan_id: str, attack_family: str
    ) -> float:
        """
        Compute penalty score (0-1) for an attack family.
        
        Higher penalty = more prior failures.
        Infra-blocked failures penalize less than genuine not-vulnerable.
        """
        ...
    
    @abstractmethod
    def clear(self, scan_id: Optional[str] = None) -> None:
        """Clear memory for a scan (or all scans if None)."""
        ...


# ─────────────────────────────────────────────────────────────
# SQLite Backend (Local Development)
# ─────────────────────────────────────────────────────────────

class SQLiteAttackMemory(AttackMemoryStore):
    """SQLite-backed attack memory for local development."""
    
    def __init__(self, db_path: str = "attack_memory.db"):
        self.db_path = db_path
        self._init_db()
    
    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS attack_attempts (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    attempt_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    plan_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    attack_family TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    result TEXT NOT NULL,
                    failure_class TEXT DEFAULT 'not_vulnerable',
                    failure_reason TEXT DEFAULT '',
                    infra_indicators TEXT DEFAULT '[]',
                    response_indicators TEXT DEFAULT '[]',
                    response_code INTEGER,
                    response_time_ms REAL,
                    evidence TEXT,
                    created_at REAL NOT NULL
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_scan_family
                ON attack_attempts(scan_id, attack_family)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_scan_target
                ON attack_attempts(scan_id, target)
            """)
    
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn
    
    def record_attempt(self, scan_id: str, attempt: AttackAttempt) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO attack_attempts (
                    id, scan_id, attempt_id, timestamp, plan_id, target,
                    attack_type, attack_family, payload, result,
                    failure_class, failure_reason, infra_indicators,
                    response_indicators, response_code, response_time_ms,
                    evidence, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    scan_id,
                    attempt.attempt_id,
                    attempt.timestamp,
                    attempt.plan_id,
                    attempt.target,
                    attempt.attack_type,
                    attempt.attack_family,
                    attempt.payload,
                    attempt.result.value,
                    attempt.failure_class.value,
                    attempt.failure_reason,
                    json.dumps(attempt.infra_indicators),
                    json.dumps(attempt.response_indicators),
                    attempt.response_code,
                    attempt.response_time_ms,
                    attempt.evidence,
                    time.time(),
                ),
            )
        logger.debug(
            "Recorded attempt %s: %s → %s (%s)",
            attempt.attempt_id, attempt.attack_type,
            attempt.result.value, attempt.failure_class.value,
        )
    
    def get_attempts(
        self,
        scan_id: str,
        attack_family: Optional[str] = None,
        target: Optional[str] = None,
        result: Optional[AttackResult] = None,
    ) -> list[AttackAttempt]:
        query = "SELECT * FROM attack_attempts WHERE scan_id = ?"
        params: list[Any] = [scan_id]
        
        if attack_family:
            query += " AND attack_family = ?"
            params.append(attack_family)
        if target:
            query += " AND target = ?"
            params.append(target)
        if result:
            query += " AND result = ?"
            params.append(result.value)
        
        query += " ORDER BY created_at ASC"
        
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        
        return [self._row_to_attempt(row) for row in rows]
    
    def get_family_stats(self, scan_id: str) -> dict[str, dict]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT attack_family, result, failure_class, COUNT(*) as cnt
                FROM attack_attempts
                WHERE scan_id = ?
                GROUP BY attack_family, result, failure_class
                """,
                (scan_id,),
            ).fetchall()
        
        stats: dict[str, dict] = {}
        for row in rows:
            family = row["attack_family"]
            if family not in stats:
                stats[family] = {
                    "total": 0,
                    "successes": 0,
                    "failures": 0,
                    "failure_classes": {},
                    "penalty_score": 0.0,
                }
            
            stats[family]["total"] += row["cnt"]
            if row["result"] == "success":
                stats[family]["successes"] += row["cnt"]
            else:
                stats[family]["failures"] += row["cnt"]
                fc = row["failure_class"]
                stats[family]["failure_classes"][fc] = (
                    stats[family]["failure_classes"].get(fc, 0) + row["cnt"]
                )
        
        # Compute penalties
        for family, s in stats.items():
            s["penalty_score"] = self._compute_penalty_from_stats(s)
        
        return stats
    
    def get_infra_indicators(self, scan_id: str) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT DISTINCT infra_indicators
                FROM attack_attempts
                WHERE scan_id = ? AND infra_indicators != '[]'
                """,
                (scan_id,),
            ).fetchall()
        
        indicators: set[str] = set()
        for row in rows:
            parsed = json.loads(row["infra_indicators"])
            indicators.update(parsed)
        
        return sorted(indicators)
    
    def compute_family_penalty(
        self, scan_id: str, attack_family: str
    ) -> float:
        stats = self.get_family_stats(scan_id)
        if attack_family not in stats:
            return 0.0
        return stats[attack_family]["penalty_score"]
    
    def clear(self, scan_id: Optional[str] = None) -> None:
        with self._connect() as conn:
            if scan_id:
                conn.execute(
                    "DELETE FROM attack_attempts WHERE scan_id = ?",
                    (scan_id,),
                )
            else:
                conn.execute("DELETE FROM attack_attempts")
    
    @staticmethod
    def _compute_penalty_from_stats(stats: dict) -> float:
        """
        Penalty scoring logic:
          - true not_vulnerable failures: 0.3 per failure
          - infra_blocked failures: 0.1 per failure (different strategy needed)
          - needs_auth: 0.05 per failure (might succeed with creds)
          - successes: -0.2 per success (reduce penalty)
        
        Clamped to [0.0, 1.0].
        """
        penalty = 0.0
        fc = stats.get("failure_classes", {})
        
        penalty += fc.get("not_vulnerable", 0) * 0.3
        penalty += fc.get("infra_blocked", 0) * 0.1
        penalty += fc.get("needs_auth", 0) * 0.05
        penalty += fc.get("partial_match", 0) * 0.1
        penalty += fc.get("timeout", 0) * 0.05
        penalty += fc.get("rate_limited", 0) * 0.05
        
        # Successes reduce penalty
        penalty -= stats.get("successes", 0) * 0.2
        
        return max(0.0, min(1.0, penalty))
    
    @staticmethod
    def _row_to_attempt(row: sqlite3.Row) -> AttackAttempt:
        return AttackAttempt(
            attempt_id=row["attempt_id"],
            timestamp=row["timestamp"],
            plan_id=row["plan_id"],
            target=row["target"],
            attack_type=row["attack_type"],
            attack_family=row["attack_family"],
            payload=row["payload"],
            result=AttackResult(row["result"]),
            failure_class=FailureClass(row["failure_class"]),
            failure_reason=row["failure_reason"],
            infra_indicators=json.loads(row["infra_indicators"]),
            response_indicators=json.loads(row["response_indicators"]),
            response_code=row["response_code"],
            response_time_ms=row["response_time_ms"],
            evidence=row["evidence"],
        )


# ─────────────────────────────────────────────────────────────
# Redis Backend (Production)
# ─────────────────────────────────────────────────────────────

class RedisAttackMemory(AttackMemoryStore):
    """Redis-backed attack memory for production use."""
    
    def __init__(
        self,
        host: str = "localhost",
        port: int = 6379,
        db: int = 0,
        prefix: str = "nullbreach:memory:",
    ):
        try:
            import redis
            self.redis = redis.Redis(
                host=host, port=port, db=db,
                decode_responses=True,
            )
            self.redis.ping()
        except ImportError:
            raise RuntimeError(
                "Redis package not installed. "
                "Install with: pip install redis"
            )
        except Exception as e:
            raise RuntimeError(f"Cannot connect to Redis: {e}")
        
        self.prefix = prefix
    
    def _key(self, scan_id: str, suffix: str = "") -> str:
        return f"{self.prefix}{scan_id}:{suffix}" if suffix else f"{self.prefix}{scan_id}"
    
    def record_attempt(self, scan_id: str, attempt: AttackAttempt) -> None:
        key = self._key(scan_id, "attempts")
        data = attempt.model_dump_json()
        self.redis.rpush(key, data)
        
        # Also index by family for fast lookup
        family_key = self._key(scan_id, f"family:{attempt.attack_family}")
        self.redis.rpush(family_key, data)
        
        # Track infra indicators
        if attempt.infra_indicators:
            ind_key = self._key(scan_id, "infra_indicators")
            for indicator in attempt.infra_indicators:
                self.redis.sadd(ind_key, indicator)
    
    def get_attempts(
        self,
        scan_id: str,
        attack_family: Optional[str] = None,
        target: Optional[str] = None,
        result: Optional[AttackResult] = None,
    ) -> list[AttackAttempt]:
        if attack_family:
            key = self._key(scan_id, f"family:{attack_family}")
        else:
            key = self._key(scan_id, "attempts")
        
        raw = self.redis.lrange(key, 0, -1)
        attempts = [AttackAttempt.model_validate_json(r) for r in raw]
        
        # Apply in-memory filters
        if target:
            attempts = [a for a in attempts if a.target == target]
        if result:
            attempts = [a for a in attempts if a.result == result]
        
        return attempts
    
    def get_family_stats(self, scan_id: str) -> dict[str, dict]:
        attempts = self.get_attempts(scan_id)
        stats: dict[str, dict] = {}
        
        for attempt in attempts:
            family = attempt.attack_family
            if family not in stats:
                stats[family] = {
                    "total": 0, "successes": 0, "failures": 0,
                    "failure_classes": {}, "penalty_score": 0.0,
                }
            
            stats[family]["total"] += 1
            if attempt.result == AttackResult.SUCCESS:
                stats[family]["successes"] += 1
            else:
                stats[family]["failures"] += 1
                fc = attempt.failure_class.value
                stats[family]["failure_classes"][fc] = (
                    stats[family]["failure_classes"].get(fc, 0) + 1
                )
        
        for family, s in stats.items():
            s["penalty_score"] = SQLiteAttackMemory._compute_penalty_from_stats(s)
        
        return stats
    
    def get_infra_indicators(self, scan_id: str) -> list[str]:
        key = self._key(scan_id, "infra_indicators")
        return sorted(self.redis.smembers(key))
    
    def compute_family_penalty(
        self, scan_id: str, attack_family: str
    ) -> float:
        stats = self.get_family_stats(scan_id)
        if attack_family not in stats:
            return 0.0
        return stats[attack_family]["penalty_score"]
    
    def clear(self, scan_id: Optional[str] = None) -> None:
        if scan_id:
            pattern = self._key(scan_id, "*")
            keys = self.redis.keys(pattern)
            if keys:
                self.redis.delete(*keys)
        else:
            pattern = f"{self.prefix}*"
            keys = self.redis.keys(pattern)
            if keys:
                self.redis.delete(*keys)


# ─────────────────────────────────────────────────────────────
# Factory
# ─────────────────────────────────────────────────────────────

def create_memory_store(
    backend: str = "sqlite",
    **kwargs: Any,
) -> AttackMemoryStore:
    """
    Factory for creating attack memory stores.
    
    Args:
        backend: "sqlite" or "redis"
        **kwargs: Passed to the backend constructor
    """
    if backend == "sqlite":
        return SQLiteAttackMemory(**kwargs)
    elif backend == "redis":
        return RedisAttackMemory(**kwargs)
    else:
        raise ValueError(f"Unknown backend: {backend}. Use 'sqlite' or 'redis'.")
