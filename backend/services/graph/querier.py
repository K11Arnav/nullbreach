"""
Graph querier — Agent 2 calls these instead of using the flat CVE list.
Returns structured dicts ready for hypothesis generation.
"""

import logging
from backend.services.graph.schema import get_conn
from backend.services.graph.embedder import embed_text

logger = logging.getLogger(__name__)


def get_vulnerable_routes(scan_id: str, min_cvss: float = 0.0) -> list[dict]:
    """
    Returns routes from this scan that use packages affected by CVEs.
    This is the core graph query — traverses Route → Package → CVE.
    """
    conn = get_conn()
    try:
        result = conn.execute("""
            MATCH (r:Route {scan_id: $scan_id})-[:USES]->(p:Package)<-[:AFFECTS]-(c:CVE)
            WHERE c.cvss_score >= $min_cvss
            RETURN r.path, r.method, r.auth_required, r.file,
                   p.name, p.version,
                   c.id, c.severity, c.cvss_score, c.description, c.exploit_available
            ORDER BY c.cvss_score DESC
        """, {"scan_id": scan_id, "min_cvss": min_cvss})

        rows = []
        while result.has_next():
            row = result.get_next()
            rows.append({
                "route_path": row[0],
                "method": row[1],
                "auth_required": row[2],
                "file": row[3],
                "package_name": row[4],
                "package_version": row[5],
                "cve_id": row[6],
                "severity": row[7],
                "cvss_score": row[8],
                "description": row[9],
                "exploit_available": row[10],
            })
        return rows
    except Exception as e:
        logger.warning("get_vulnerable_routes failed: %s", e)
        return []


def get_unauthenticated_vulnerable_routes(scan_id: str) -> list[dict]:
    """
    Highest priority: public routes using packages with known CVEs.
    These are the most dangerous — no auth barrier before exploit.
    """
    conn = get_conn()
    try:
        result = conn.execute("""
            MATCH (r:Route {scan_id: $scan_id, auth_required: false})
                  -[:USES]->(p:Package)<-[:AFFECTS]-(c:CVE)
            RETURN r.path, r.method, p.name, p.version,
                   c.id, c.severity, c.cvss_score, c.exploit_available, c.description
            ORDER BY c.cvss_score DESC
        """, {"scan_id": scan_id})

        rows = []
        while result.has_next():
            row = result.get_next()
            rows.append({
                "route_path": row[0],
                "method": row[1],
                "package": row[2],
                "version": row[3],
                "cve_id": row[4],
                "severity": row[5],
                "cvss_score": row[6],
                "exploit_available": row[7],
                "description": row[8],
            })
        return rows
    except Exception as e:
        logger.warning("get_unauthenticated_vulnerable_routes failed: %s", e)
        return []


def get_vuln_classes_in_scan(scan_id: str) -> list[str]:
    """
    Returns vulnerability class names present in this scan.
    Used by Agent 2 to generate class-specific hypotheses.
    """
    conn = get_conn()
    try:
        result = conn.execute("""
            MATCH (r:Route {scan_id: $scan_id})-[:USES]->(p:Package)
                  <-[:AFFECTS]-(c:CVE)-[:INSTANCE_OF]->(v:VulnClass)
            RETURN DISTINCT v.name
        """, {"scan_id": scan_id})

        classes = []
        while result.has_next():
            classes.append(result.get_next()[0])
        return classes
    except Exception as e:
        logger.warning("get_vuln_classes_in_scan failed: %s", e)
        return []


def semantic_search_cves(query: str, top_k: int = 5) -> list[dict]:
    """
    Semantic similarity search over CVE descriptions using embeddings.
    Used when Agent 2 has a hypothesis text and wants related CVEs.
    """
    conn = get_conn()
    query_embedding = embed_text(query)

    try:
        # Kuzu vector similarity via manual cosine — replace with
        # native vector index once Kuzu adds support
        result = conn.execute("""
            MATCH (c:CVE)
            RETURN c.id, c.severity, c.cvss_score, c.description,
                   c.exploit_available, c.embedding
            LIMIT 200
        """)

        import numpy as np
        q = np.array(query_embedding)
        scored = []

        while result.has_next():
            row = result.get_next()
            emb = row[5]
            if emb and len(emb) == 384:
                sim = float(np.dot(q, np.array(emb)))
                scored.append({
                    "cve_id": row[0],
                    "severity": row[1],
                    "cvss_score": row[2],
                    "description": row[3],
                    "exploit_available": row[4],
                    "similarity": sim,
                })

        scored.sort(key=lambda x: x["similarity"], reverse=True)
        return scored[:top_k]
    except Exception as e:
        logger.warning("semantic_search_cves failed: %s", e)
        return []


def get_exploit_available_cves(scan_id: str) -> list[dict]:
    """CVEs with known public exploits affecting this scan's packages."""
    conn = get_conn()
    try:
        result = conn.execute("""
            MATCH (r:Route {scan_id: $scan_id})-[:USES]->(p:Package)
                  <-[:AFFECTS]-(c:CVE {exploit_available: true})
            RETURN DISTINCT c.id, c.severity, c.cvss_score,
                            c.description, p.name, p.version
            ORDER BY c.cvss_score DESC
        """, {"scan_id": scan_id})

        rows = []
        while result.has_next():
            row = result.get_next()
            rows.append({
                "cve_id": row[0], "severity": row[1],
                "cvss_score": row[2], "description": row[3],
                "package": row[4], "version": row[5],
            })
        return rows
    except Exception as e:
        logger.warning("get_exploit_available_cves failed: %s", e)
        return []


def get_graph_context_for_agent2(scan_id: str) -> dict:
    """
    Single call that returns everything Agent 2 needs from the graph.
    Replaces passing the flat CVE list.
    """
    return {
        "vulnerable_routes": get_vulnerable_routes(scan_id, min_cvss=4.0),
        "unauthenticated_vulnerable": get_unauthenticated_vulnerable_routes(scan_id),
        "vuln_classes": get_vuln_classes_in_scan(scan_id),
        "exploit_available": get_exploit_available_cves(scan_id),
    }
