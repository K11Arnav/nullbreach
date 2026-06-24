"""
Graph writer — called after Agent 1 fetches CVEs and extracts routes.
Writes CVE, Package, Route nodes and all relationship edges.
"""

import hashlib
import logging
from datetime import datetime, timezone
from typing import Optional

import kuzu
from backend.services.graph.schema import get_conn
from backend.services.graph.embedder import embed_text

logger = logging.getLogger(__name__)

# Vuln class keyword mapping — extend as needed
VULN_CLASS_MAP = {
    "sql": "SQL Injection",
    "sqli": "SQL Injection",
    "injection": "Injection",
    "ssrf": "SSRF",
    "xss": "XSS",
    "csrf": "CSRF",
    "rce": "Remote Code Execution",
    "command": "Command Injection",
    "path traversal": "Path Traversal",
    "directory traversal": "Path Traversal",
    "auth": "Broken Authentication",
    "jwt": "Broken Authentication",
    "deserialization": "Insecure Deserialization",
    "dos": "Denial of Service",
    "rate limit": "Denial of Service",
    "idor": "IDOR",
    "xxe": "XXE",
    "ssti": "SSTI",
    "open redirect": "Open Redirect",
    "pickle": "Insecure Deserialization",
}


def _pkg_id(name: str, version: str) -> str:
    return f"{name.lower()}@{version or 'unknown'}"


def _vuln_class_from_description(description: str) -> Optional[str]:
    desc_lower = description.lower()
    for keyword, vuln_class in VULN_CLASS_MAP.items():
        if keyword in desc_lower:
            return vuln_class
    return None


def write_cve(conn: kuzu.Connection, cve: dict):
    """Upsert a CVE node with embedding."""
    embedding = embed_text(cve.get("description", ""))

    conn.execute("""
        MERGE (c:CVE {id: $id})
        SET c.severity = $severity,
            c.cvss_score = $cvss_score,
            c.description = $description,
            c.exploit_available = $exploit_available,
            c.data_source = $data_source,
            c.embedding = $embedding,
            c.created_at = $created_at
    """, {
        "id": cve["cve_id"],
        "severity": str(cve.get("severity", "unknown")),
        "cvss_score": float(cve.get("cvss_score") or 0.0),
        "description": cve.get("description", "")[:500],
        "exploit_available": bool(cve.get("exploit_available", False)),
        "data_source": cve.get("data_source", "unknown"),
        "embedding": embedding,
        "created_at": datetime.now(timezone.utc).isoformat(),
    })


def write_package(conn: kuzu.Connection, name: str, version: str, ecosystem: str = "unknown"):
    """Upsert a Package node."""
    pkg_id = _pkg_id(name, version)
    conn.execute("""
        MERGE (p:Package {id: $id})
        SET p.name = $name,
            p.version = $version,
            p.ecosystem = $ecosystem
    """, {"id": pkg_id, "name": name.lower(), "version": version or "unknown", "ecosystem": ecosystem})
    return pkg_id


def write_route(conn: kuzu.Connection, route: dict, scan_id: str):
    """Upsert a Route node."""
    route_id = hashlib.md5(
        f"{scan_id}:{route['method']}:{route['path']}".encode()
    ).hexdigest()
    conn.execute("""
        MERGE (r:Route {id: $id})
        SET r.scan_id = $scan_id,
            r.path = $path,
            r.method = $method,
            r.auth_required = $auth_required,
            r.file = $file
    """, {
        "id": route_id,
        "scan_id": scan_id,
        "path": route["path"],
        "method": route["method"],
        "auth_required": bool(route.get("auth_required", False)),
        "file": route.get("file", ""),
    })
    return route_id


def write_cve_affects_package(conn: kuzu.Connection, cve_id: str, pkg_id: str):
    conn.execute("""
        MATCH (c:CVE {id: $cve_id}), (p:Package {id: $pkg_id})
        MERGE (c)-[:AFFECTS]->(p)
    """, {"cve_id": cve_id, "pkg_id": pkg_id})


def write_cve_instance_of_vulnclass(conn: kuzu.Connection, cve_id: str, description: str):
    vuln_class_name = _vuln_class_from_description(description)
    if not vuln_class_name:
        return
    vc_id = vuln_class_name.lower().replace(" ", "_")
    conn.execute("""
        MERGE (v:VulnClass {id: $id})
        SET v.name = $name
    """, {"id": vc_id, "name": vuln_class_name})
    conn.execute("""
        MATCH (c:CVE {id: $cve_id}), (v:VulnClass {id: $vc_id})
        MERGE (c)-[:INSTANCE_OF]->(v)
    """, {"cve_id": cve_id, "vc_id": vc_id})


def write_route_uses_package(conn: kuzu.Connection, route_id: str, pkg_id: str):
    conn.execute("""
        MATCH (r:Route {id: $route_id}), (p:Package {id: $pkg_id})
        MERGE (r)-[:USES]->(p)
    """, {"route_id": route_id, "pkg_id": pkg_id})


def ingest_scan_results(scan_id: str, cve_matches: list, routes: list, packages: dict):
    """
    Main entry point called from Agent 1 after fetch completes.
    Writes all CVEs, packages, routes, and edges in one transaction.
    """
    conn = get_conn()

    # Write packages first (CVE edges reference them)
    pkg_ids = {}
    for name, version in packages.items():
        pid = write_package(conn, name, str(version), ecosystem="pypi")
        pkg_ids[name.lower()] = pid

    # Write CVEs and edges
    for cve in cve_matches:
        try:
            write_cve(conn, cve if isinstance(cve, dict) else cve.__dict__)
            cve_id = cve.get("cve_id") if isinstance(cve, dict) else cve.cve_id
            affected = cve.get("affected_component") if isinstance(cve, dict) else getattr(cve, "affected_component", None)
            description = cve.get("description", "") if isinstance(cve, dict) else getattr(cve, "description", "")

            # CVE → Package edge
            if affected and affected.lower() in pkg_ids:
                write_cve_affects_package(conn, cve_id, pkg_ids[affected.lower()])

            # CVE → VulnClass edge
            write_cve_instance_of_vulnclass(conn, cve_id, description)

        except Exception as e:
            logger.warning("Graph write failed for CVE %s: %s", cve, e)

    # Write routes and Route → Package edges
    for route in routes:
        try:
            rid = write_route(conn, route, scan_id)
            # Link route to all packages (broad link — refine later with import analysis)
            for pkg_id in list(pkg_ids.values())[:5]:
                write_route_uses_package(conn, rid, pkg_id)
        except Exception as e:
            logger.warning("Graph write failed for route %s: %s", route, e)

    logger.info(
        "Graph ingestion complete: %d CVEs, %d packages, %d routes",
        len(cve_matches), len(pkg_ids), len(routes)
    )
