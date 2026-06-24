# backend/tools/dynamic_probes/fetcher.py

import httpx, asyncio, os
from pydantic import BaseModel
from typing import Optional, List, Dict, Any

NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")

class RawAdvisory(BaseModel):
    id: str                     # CVE ID or GHSA ID
    source: str                 # "nvd" | "osv" | "github" | "cisa_kev"
    title: str
    description: str
    severity: str               # "critical" | "high" | "medium" | "low" | "unknown"
    cvss_score: Optional[float] = None
    published: str
    affected_packages: List[str]
    affected_versions: List[str]
    references: List[str]       # URLs to PoC, patches, writeups
    raw: Dict[str, Any]         # full original response for Cerebras to read


async def fetch_all(stack: dict) -> list[RawAdvisory]:
    """
    stack: {
        "framework": "express",
        "framework_version": "4.18.2",
        "packages": {"sequelize": "6.32.1", "jsonwebtoken": "8.5.1", ...},
        "language": "javascript",
        "runtime": "node",
        "runtime_version": "18.17.0"
    }
    """
    tasks = [
        _fetch_nvd(stack),
        _fetch_osv(stack),
        _fetch_github_advisories(stack),
        _fetch_cisa_kev(stack),
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    all_advisories: list[RawAdvisory] = []
    for result in results:
        if isinstance(result, list):
            all_advisories.extend(result)
        # Silently skip failed sources — partial results are fine

    # Deduplicate by CVE ID
    seen = set()
    deduped = []
    for a in all_advisories:
        if a.id not in seen:
            seen.add(a.id)
            deduped.append(a)

    return deduped


async def _fetch_nvd(stack: dict) -> list[RawAdvisory]:
    """Query NVD CVE 2.0 API for each package in the stack."""
    advisories = []
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}

    # Build search terms: framework name + each major package
    search_terms = [stack.get("framework", "")]
    search_terms += list(stack.get("packages", {}).keys())
    search_terms = [t for t in search_terms if t][:8]  # cap at 8 queries

    async with httpx.AsyncClient(timeout=15.0) as client:
        for term in search_terms:
            try:
                resp = await client.get(
                    "https://services.nvd.nist.gov/rest/json/cves/2.0",
                    params={
                        "keywordSearch": term,
                        "pubStartDate": "2023-01-01T00:00:00.000",  # last ~2 years
                        "resultsPerPage": 10,
                    },
                    headers=headers,
                )
                if resp.status_code != 200:
                    continue
                data = resp.json()
                for item in data.get("vulnerabilities", []):
                    cve = item.get("cve", {})
                    cve_id = cve.get("id", "")
                    descriptions = cve.get("descriptions", [])
                    desc = next(
                        (d["value"] for d in descriptions if d.get("lang") == "en"),
                        ""
                    )
                    metrics = cve.get("metrics", {})
                    cvss_score = None
                    severity = "unknown"
                    for metric_key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                        if metric_key in metrics:
                            m = metrics[metric_key][0]
                            cvss_score = m.get("cvssData", {}).get("baseScore")
                            severity = m.get("cvssData", {}).get("baseSeverity", "unknown").lower()
                            break

                    refs = [r.get("url", "") for r in cve.get("references", [])]

                    advisories.append(RawAdvisory(
                        id=cve_id,
                        source="nvd",
                        title=f"{cve_id}: {desc[:80]}",
                        description=desc,
                        severity=severity,
                        cvss_score=cvss_score,
                        published=cve.get("published", ""),
                        affected_packages=[term],
                        affected_versions=[],
                        references=refs[:5],
                        raw=cve,
                    ))
            except Exception:
                continue
            await asyncio.sleep(0.6)   # NVD rate limit: ~50 req/30s without key

    return advisories


async def _fetch_osv(stack: dict) -> list[RawAdvisory]:
    """Query OSV.dev for each package. Ecosystem-aware."""
    advisories = []
    language = stack.get("language", "javascript").lower()

    ecosystem_map = {
        "javascript": "npm",
        "python": "PyPI",
        "ruby": "RubyGems",
        "java": "Maven",
        "go": "Go",
        "rust": "crates.io",
    }
    ecosystem = ecosystem_map.get(language, "npm")

    packages = {stack.get("framework", ""): stack.get("framework_version", "")}
    packages.update(stack.get("packages", {}))

    async with httpx.AsyncClient(timeout=15.0) as client:
        for pkg_name, pkg_version in packages.items():
            if not pkg_name:
                continue
            try:
                payload = {
                    "package": {"name": pkg_name, "ecosystem": ecosystem}
                }
                if pkg_version:
                    payload["version"] = pkg_version

                resp = await client.post(
                    "https://api.osv.dev/v1/query",
                    json=payload,
                )
                if resp.status_code != 200:
                    continue

                data = resp.json()
                for vuln in data.get("vulns", [])[:5]:   # cap per package
                    vuln_id = vuln.get("id", "")
                    summary = vuln.get("summary", "")
                    details = vuln.get("details", "")
                    desc = f"{summary}\n\n{details}".strip()
                    severity = "unknown"
                    if vuln.get("severity"):
                        severity = vuln["severity"][0].get("score", "unknown").lower()

                    refs = [r.get("url", "") for r in vuln.get("references", [])]
                    affected_versions = []
                    for affected in vuln.get("affected", []):
                        for r in affected.get("ranges", []):
                            for event in r.get("events", []):
                                if "introduced" in event or "fixed" in event:
                                    affected_versions.append(str(event))

                    advisories.append(RawAdvisory(
                        id=vuln_id,
                        source="osv",
                        title=f"{vuln_id}: {summary[:80]}",
                        description=desc,
                        severity=severity,
                        cvss_score=None,
                        published=vuln.get("published", ""),
                        affected_packages=[pkg_name],
                        affected_versions=affected_versions[:5],
                        references=refs[:5],
                        raw=vuln,
                    ))
            except Exception:
                continue

    return advisories


async def _fetch_github_advisories(stack: dict) -> list[RawAdvisory]:
    """Query GitHub Advisory Database via GraphQL."""
    if not GITHUB_TOKEN:
        return []   # skip if no token

    packages = list(stack.get("packages", {}).keys())
    packages.append(stack.get("framework", ""))
    packages = [p for p in packages if p][:5]

    advisories = []
    query = """
    query($ecosystem: SecurityAdvisoryEcosystem, $package: String) {
      securityVulnerabilities(ecosystem: $ecosystem, package: $package, first: 5) {
        nodes {
          advisory {
            ghsaId
            summary
            description
            severity
            publishedAt
            references { url }
            cvss { score }
          }
          vulnerableVersionRange
          firstPatchedVersion { identifier }
        }
      }
    }
    """
    ecosystem_map = {
        "javascript": "NPM",
        "python": "PIP",
        "ruby": "RUBYGEMS",
        "java": "MAVEN",
        "go": "GO",
        "rust": "RUST",
    }
    ecosystem = ecosystem_map.get(stack.get("language", "javascript").lower(), "NPM")

    async with httpx.AsyncClient(timeout=15.0) as client:
        for pkg in packages:
            try:
                resp = await client.post(
                    "https://api.github.com/graphql",
                    json={"query": query, "variables": {"ecosystem": ecosystem, "package": pkg}},
                    headers={
                        "Authorization": f"Bearer {GITHUB_TOKEN}",
                        "Content-Type": "application/json",
                    }
                )
                if resp.status_code != 200:
                    continue
                data = resp.json()
                nodes = data.get("data", {}).get("securityVulnerabilities", {}).get("nodes", [])
                for node in nodes:
                    adv = node.get("advisory", {})
                    ghsa_id = adv.get("ghsaId", "")
                    refs = [r.get("url", "") for r in adv.get("references", [])]
                    advisories.append(RawAdvisory(
                        id=ghsa_id,
                        source="github",
                        title=f"{ghsa_id}: {adv.get('summary', '')[:80]}",
                        description=f"{adv.get('summary', '')}\n\n{adv.get('description', '')}",
                        severity=adv.get("severity", "unknown").lower(),
                        cvss_score=adv.get("cvss", {}).get("score"),
                        published=adv.get("publishedAt", ""),
                        affected_packages=[pkg],
                        affected_versions=[node.get("vulnerableVersionRange", "")],
                        references=refs[:5],
                        raw=adv,
                    ))
            except Exception:
                continue

    return advisories


async def _fetch_cisa_kev(stack: dict) -> list[RawAdvisory]:
    """
    Fetch CISA Known Exploited Vulnerabilities catalog.
    Filter by vendor/product matching the detected stack.
    CISA KEV = actively exploited in the wild = highest priority.
    """
    keywords = set()
    keywords.add(stack.get("framework", "").lower())
    keywords.add(stack.get("language", "").lower())
    keywords.add(stack.get("runtime", "").lower())
    keywords.update(k.lower() for k in stack.get("packages", {}).keys())
    keywords.discard("")

    advisories = []
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
            )
            if resp.status_code != 200:
                return []
            catalog = resp.json()
            for vuln in catalog.get("vulnerabilities", []):
                product = vuln.get("product", "").lower()
                vendor = vuln.get("vendorProject", "").lower()
                desc = vuln.get("shortDescription", "")
                if any(kw in product or kw in vendor or kw in desc.lower()
                       for kw in keywords):
                    advisories.append(RawAdvisory(
                        id=vuln.get("cveID", ""),
                        source="cisa_kev",
                        title=f"[ACTIVELY EXPLOITED] {vuln.get('cveID')}: {vuln.get('vulnerabilityName', '')}",
                        description=f"CISA KEV — actively exploited in the wild.\n{desc}\n"
                                    f"Required action: {vuln.get('requiredAction', '')}",
                        severity="critical",   # KEV = always treat as critical
                        cvss_score=None,
                        published=vuln.get("dateAdded", ""),
                        affected_packages=[product],
                        affected_versions=[],
                        references=[vuln.get("notes", "")],
                        raw=vuln,
                    ))
    except Exception:
        pass

    return advisories
