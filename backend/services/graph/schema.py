"""
Kuzu graph schema for NULLBREACH vulnerability knowledge graph.
Run init_schema() once on startup — it is idempotent (CREATE IF NOT EXISTS).
"""

import kuzu
from typing import Optional

import os
from pathlib import Path

DB_PATH = "data/nullbreach_graph"  # relative to repo root, created automatically


def get_db() -> kuzu.Database:
    # Ensure parent directory exists for Kuzu
    parent_dir = Path(DB_PATH).parent
    if not parent_dir.exists():
        parent_dir.mkdir(parents=True, exist_ok=True)
    return kuzu.Database(DB_PATH)


def get_conn(db: Optional[kuzu.Database] = None) -> kuzu.Connection:
    return kuzu.Connection(db or get_db())


def init_schema(conn: kuzu.Connection):
    """
    Create all node and relationship tables if they don't exist.
    Safe to call on every startup.
    """
    statements = [
        # Node tables
        """CREATE NODE TABLE IF NOT EXISTS CVE (
            id STRING PRIMARY KEY,
            severity STRING,
            cvss_score DOUBLE,
            description STRING,
            exploit_available BOOLEAN,
            data_source STRING,
            embedding DOUBLE[384],
            created_at STRING
        )""",
        """CREATE NODE TABLE IF NOT EXISTS Package (
            id STRING PRIMARY KEY,
            name STRING,
            version STRING,
            ecosystem STRING
        )""",
        """CREATE NODE TABLE IF NOT EXISTS VulnClass (
            id STRING PRIMARY KEY,
            name STRING,
            description STRING
        )""",
        """CREATE NODE TABLE IF NOT EXISTS Route (
            id STRING PRIMARY KEY,
            scan_id STRING,
            path STRING,
            method STRING,
            auth_required BOOLEAN,
            file STRING
        )""",
        """CREATE NODE TABLE IF NOT EXISTS Advisory (
            id STRING PRIMARY KEY,
            source STRING,
            published_date STRING,
            url STRING
        )""",
        """CREATE NODE TABLE IF NOT EXISTS Patch (
            id STRING PRIMARY KEY,
            fixed_version STRING,
            description STRING,
            breaking BOOLEAN
        )""",
        # Relationship tables
        "CREATE REL TABLE IF NOT EXISTS AFFECTS (FROM CVE TO Package)",
        "CREATE REL TABLE IF NOT EXISTS INSTANCE_OF (FROM CVE TO VulnClass)",
        "CREATE REL TABLE IF NOT EXISTS REPORTED_BY (FROM CVE TO Advisory)",
        "CREATE REL TABLE IF NOT EXISTS FIXED_BY (FROM CVE TO Patch)",
        "CREATE REL TABLE IF NOT EXISTS RELATED_TO (FROM CVE TO CVE)",
        "CREATE REL TABLE IF NOT EXISTS USES (FROM Route TO Package)",
        "CREATE REL TABLE IF NOT EXISTS EXPLOITS_VIA (FROM VulnClass TO VulnClass)",
    ]
    for stmt in statements:
        conn.execute(stmt)
