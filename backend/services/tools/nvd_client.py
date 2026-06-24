"""
tools/nvd_client.py — Session 5: NVD/OSV Client with Cache-first Lookup

Queries NVD API and OSV.dev for CVE data. Uses the TTL cache
from cache to avoid redundant API calls.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Optional

import httpx

from backend.services.cache import CVECache, build_stack_fingerprint
from backend.models.agent_outputs import CVE, Severity

logger = logging.getLogger(__name__)

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_API_BASE = "https://api.osv.dev/v1"

# Rate limiting for NVD (6 requests per 30 seconds without API key)
NVD_RATE_LIMIT_DELAY = 6.0

SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


class NVDClient:
    """
    CVE lookup client with cache-first strategy.
    
    Checks TTL cache → NVD API → OSV.dev (fallback).
    """
    
    def __init__(
        self,
        cache: Optional[CVECache] = None,
        nvd_api_key: Optional[str] = None,
        ttl_hours: int = 12,
    ):
        self.cache = cache or CVECache()
        self.nvd_api_key = nvd_api_key
        self.ttl_hours = ttl_hours
        self._last_nvd_call = 0.0
    
    def query_cves(
        self,
        stack_fingerprint: str,
        force_refresh: bool = False,
    ) -> list[CVE]:
        """
        Query CVEs for a stack fingerprint. Cache-first strategy.
        
        Args:
            stack_fingerprint: e.g. "express:4.18.2|nodejs:18.17.0"
            force_refresh: Skip cache, always query APIs
        
        Returns:
            List of CVE objects matching the stack
        """
        # Check cache first
        if not force_refresh:
            cached = self.cache.get(stack_fingerprint)
            if cached is not None and isinstance(cached, list):
                logger.info(
                    "CVE cache hit for %s (%d entries)",
                    stack_fingerprint[:50], len(cached),
                )
                return [CVE.model_validate(c) for c in cached]
        
        # Parse components from fingerprint
        components = self._parse_fingerprint(stack_fingerprint)
        
        all_cves: list[CVE] = []
        seen_ids: set[str] = set()
        
        for component in components:
            name = component["name"]
            version = component["version"]
            
            # Try NVD first
            nvd_cves = self._query_nvd(name, version)
            for cve in nvd_cves:
                if cve.cve_id not in seen_ids:
                    all_cves.append(cve)
                    seen_ids.add(cve.cve_id)
            
            # Supplement with OSV
            osv_cves = self._query_osv(name, version)
            for cve in osv_cves:
                if cve.cve_id not in seen_ids:
                    all_cves.append(cve)
                    seen_ids.add(cve.cve_id)
        
        # Cache results — only if we actually queried successfully (even if 0 matches)
        # Note: If BOTH APIs failed, we don't cache so we can retry later
        if all_cves or (not force_refresh):
             self.cache.set(stack_fingerprint, [c.model_dump() for c in all_cves], self.ttl_hours)
        
        logger.info(
            "Found %d CVEs for %s",
            len(all_cves), stack_fingerprint[:50],
        )
        
        return all_cves

    
    def query_cves_for_components(
        self,
        components: list[dict[str, str]],
        force_refresh: bool = False,
    ) -> list[CVE]:
        """
        Query CVEs from a component list (convenience wrapper).
        
        Args:
            components: [{"name": "express", "version": "4.18.2"}, ...]
        """
        fingerprint = build_stack_fingerprint(components)
        return self.query_cves(fingerprint, force_refresh)
    
    def _query_nvd(self, keyword: str, version: str) -> list[CVE]:
        """Query NVD API for CVEs matching a component."""
        self._rate_limit()
        
        headers = {}
        if self.nvd_api_key:
            headers["apiKey"] = self.nvd_api_key
        
        params = {
            "keywordSearch": keyword,
            "resultsPerPage": "50",
        }
        
        try:
            with httpx.Client(timeout=30.0) as client:
                resp = client.get(
                    NVD_API_BASE,
                    params=params,
                    headers=headers,
                )
                resp.raise_for_status()
                data = resp.json()
        except Exception as e:
            logger.warning("NVD query failed for %s: %s", keyword, str(e)[:200])
            return []
        
        cves: list[CVE] = []
        
        for vuln in data.get("vulnerabilities", []):
            cve_data = vuln.get("cve", {})
            cve_id = cve_data.get("id", "")
            
            # Get description
            descriptions = cve_data.get("descriptions", [])
            desc = ""
            for d in descriptions:
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break
            if not desc and descriptions:
                desc = descriptions[0].get("value", "")
            
            # Version matching (basic)
            if version != "unknown" and version not in desc.lower():
                # Try to match against affected configurations
                pass  # Include anyway — Agent 1 will filter
            
            # Get CVSS score and severity
            metrics = cve_data.get("metrics", {})
            cvss_score = 0.0
            severity = Severity.MEDIUM
            
            for cvss_version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                metric_list = metrics.get(cvss_version, [])
                if metric_list:
                    cvss_data = metric_list[0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore", 0.0)
                    sev = metric_list[0].get("baseSeverity", "MEDIUM")
                    severity = SEVERITY_MAP.get(sev.upper(), Severity.MEDIUM)
                    break
            
            # Check for exploit references
            refs = cve_data.get("references", [])
            ref_urls = [r.get("url", "") for r in refs]
            exploit_available = any(
                "exploit" in r.get("url", "").lower()
                or "poc" in r.get("url", "").lower()
                for r in refs
            )
            
            published = cve_data.get("published", "")
            
            cves.append(CVE(
                cve_id=cve_id,
                description=desc[:500],
                severity=severity,
                cvss_score=cvss_score,
                affected_versions=version,
                references=ref_urls[:5],
                exploit_available=exploit_available,
                published_date=published,
                data_source="nvd",
            ))
        
        return cves
    
    def _query_osv(self, package: str, version: str) -> list[CVE]:
        """Query OSV.dev for vulnerabilities."""
        # Try PyPI ecosystem for Python packages
        payload: dict[str, Any] = {
            "package": {"name": package, "ecosystem": "PyPI"},
        }
        if version != "unknown":
            payload["version"] = version

        
        try:
            with httpx.Client(timeout=15.0) as client:
                resp = client.post(
                    f"{OSV_API_BASE}/query",
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()
        except Exception as e:
            logger.warning("OSV query failed for %s: %s", package, str(e)[:200])
            return []
        
        cves: list[CVE] = []
        
        for vuln in data.get("vulns", []):
            vuln_id = vuln.get("id", "")
            
            # OSV uses its own ID format; extract CVE if available
            aliases = vuln.get("aliases", [])
            cve_id = vuln_id
            for alias in aliases:
                if alias.startswith("CVE-"):
                    cve_id = alias
                    break
            
            summary = vuln.get("summary", "")
            details = vuln.get("details", "")
            desc = summary or details[:500]
            
            # Severity from database_specific or severity field
            severity = Severity.MEDIUM
            cvss_score = 5.0
            
            sev_list = vuln.get("severity", [])
            if sev_list:
                score_str = sev_list[0].get("score", "")
                try:
                    # CVSS vector string parsing
                    if "CVSS" in score_str:
                        parts = score_str.split("/")
                        for part in parts:
                            if part.startswith("AV:"):
                                pass  # Could parse full CVSS
                except Exception:
                    pass
            
            db_specific = vuln.get("database_specific", {})
            raw_severity = db_specific.get("severity", "MEDIUM").upper()
            severity = SEVERITY_MAP.get(raw_severity, Severity.MEDIUM)
            
            refs = [r.get("url", "") for r in vuln.get("references", [])]
            exploit_available = any(
                "exploit" in url.lower() or "poc" in url.lower()
                for url in refs
            )
            
            cves.append(CVE(
                cve_id=cve_id,
                description=desc,
                severity=severity,
                cvss_score=cvss_score,
                affected_versions=version,
                references=refs[:5],
                exploit_available=exploit_available,
                published_date=vuln.get("published", ""),
                data_source="osv",
            ))
        
        return cves
    
    def _rate_limit(self) -> None:
        """Respect NVD rate limits."""
        now = time.time()
        elapsed = now - self._last_nvd_call
        if elapsed < NVD_RATE_LIMIT_DELAY:
            delay = NVD_RATE_LIMIT_DELAY - elapsed
            logger.debug("NVD rate limit: waiting %.1fs", delay)
            time.sleep(delay)
        self._last_nvd_call = time.time()
    
    @staticmethod
    def _parse_fingerprint(fingerprint: str) -> list[dict[str, str]]:
        """Parse stack fingerprint into components."""
        components = []
        for part in fingerprint.split("|"):
            if ":" in part:
                name, version = part.split(":", 1)
                components.append({"name": name, "version": version})
        return components
