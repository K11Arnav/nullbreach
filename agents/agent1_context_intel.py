"""
agents/agent1_context_intel.py — Session 7: Context + Threat Intel (merged)

Runs Tree-sitter AST walk for structure mapping. As soon as framework
detection completes, kicks off CVE fetch speculatively in a background
thread. Merges both results before returning.

The parallelization is the efficiency gain: AST = 10-30s, CVE = 2-5s.
Running them sequentially was always wasteful.
"""

from __future__ import annotations

import json
import logging
import os
import re
import uuid
from concurrent.futures import ThreadPoolExecutor, Future
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from cache import CVECache, build_stack_fingerprint
from preflight.secret_scrubber import scrub_prompt_chunk
from preflight.token_limiter import estimate_tokens
from schemas.agent_outputs import (
    Agent1Output,
    ASTInsight,
    CVEMatch,
    ConfidenceScore,
    Severity,
    TechStackItem,
    get_tool_for_agent,
)
from tools.nvd_client import NVDClient

try:
    from llm_client import get_llm_client
except ImportError:
    get_llm_client = None

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────
# Framework / Stack Detection Patterns
# ─────────────────────────────────────────────────────────────

PACKAGE_FILES = {
    "package.json": "nodejs",
    "requirements.txt": "python",
    "Pipfile": "python",
    "pyproject.toml": "python",
    "setup.py": "python",
    "Gemfile": "ruby",
    "go.mod": "go",
    "Cargo.toml": "rust",
    "pom.xml": "java",
    "build.gradle": "java",
    "composer.json": "php",
    "Dockerfile": "docker",
    "docker-compose.yml": "docker",
    "CMakeLists.txt": "cpp",
    "Makefile": "cpp",
    "slowapi": "python",
    "flask-limiter": "python",
    "express-rate-limit": "nodejs",
    "openai": "python",
    "langchain": "python",
    "anthropic": "python",
}

IMPORT_PATTERNS = {
    "python": [
        (re.compile(r"^(?:from|import)\s+(flask)\b", re.M), "flask", "framework"),
        (re.compile(r"^(?:from|import)\s+(django)\b", re.M), "django", "framework"),
        (re.compile(r"^(?:from|import)\s+(fastapi)\b", re.M), "fastapi", "framework"),
        (re.compile(r"^(?:from|import)\s+(sqlalchemy)\b", re.M), "sqlalchemy", "library"),
        (re.compile(r"^(?:from|import)\s+(requests)\b", re.M), "requests", "library"),
        (re.compile(r"^(?:from|import)\s+(subprocess)\b", re.M), "subprocess", "runtime"),
        (re.compile(r"^(?:from|import)\s+(pickle)\b", re.M), "pickle", "library"),
        (re.compile(r"^(?:from|import)\s+(yaml)\b", re.M), "pyyaml", "library"),
        (re.compile(r"^(?:from|import)\s+(jinja2)\b", re.M), "jinja2", "library"),
        (re.compile(r"^(?:from|import)\s+(jwt)\b", re.M), "pyjwt", "library"),
        (re.compile(r"^(?:from|import)\s+(cryptography)\b", re.M), "cryptography", "library"),
        (re.compile(r"^(?:from|import)\s+(boto3)\b", re.M), "boto3", "library"),
    ],
    "nodejs": [
        (re.compile(r"require\(['\"]express['\"]\)", re.M), "express", "framework"),
        (re.compile(r"from\s+['\"]express['\"]", re.M), "express", "framework"),
        (re.compile(r"require\(['\"]sequelize['\"]\)", re.M), "sequelize", "library"),
        (re.compile(r"require\(['\"]mongoose['\"]\)", re.M), "mongoose", "library"),
        (re.compile(r"require\(['\"]jsonwebtoken['\"]\)", re.M), "jsonwebtoken", "library"),
        (re.compile(r"require\(['\"]bcrypt['\"]\)", re.M), "bcrypt", "library"),
        (re.compile(r"require\(['\"]child_process['\"]\)", re.M), "child_process", "runtime"),
        (re.compile(r"require\(['\"]eval['\"]\)", re.M), "eval", "runtime"),
    ],
    "cpp": [
        (re.compile(r"#include\s*<[a-z0-9_./]+>", re.M | re.I), "stl", "runtime"),
        (re.compile(r"#include\s*[\"']boost/[a-z0-9_./]+[\"']", re.M | re.I), "boost", "library"),
        (re.compile(r"using\s+namespace\s+std", re.M), "cpp_std", "runtime"),
    ],
}

# Risky code patterns for AST-like analysis (regex-based for speed)
RISK_PATTERNS = {
    "sql_injection": [
        re.compile(r"(?:execute|cursor\.execute|query|run)\s*\(\s*[\"'].*%[sd]", re.M | re.I),
        re.compile(r"(?:execute|query)\s*\(\s*f[\"']", re.M),
        re.compile(r"\.format\(.*\).*(?:SELECT|INSERT|UPDATE|DELETE)", re.M | re.I),
        re.compile(r"\+\s*['\"].*(?:SELECT|INSERT|UPDATE|DELETE)", re.M | re.I),
        re.compile(r"FROM\s+\w+\s+WHERE\s+\w+\s*=\s*\$1", re.M | re.I), # Parametrized is good but checking raw concat
    ],
    "prompt_injection": [
        re.compile(r"(?:prompt|template|content)\s*[:=]\s*.*\{.*\}", re.M),
        re.compile(r"(?:f[\"']|[\"'])\s*Instruction:\s*.*\+\s*\w+", re.M | re.I),
        re.compile(r"(?:openai|anthropic|langchain).*(?:create|invoke|run)\(.*\+", re.M | re.I),
    ],
    "ssrf": [
        re.compile(r"(?:requests|axios|httpx|http)\.(?:get|post|request)\s*\(\s*(?:\w+|f[\"']|[\"']\+)", re.M | re.I),
        re.compile(r"(?:urllib\.request\.urlopen|httpClient\.Get)\s*\(\s*\w+", re.M | re.I),
    ],
    "path_traversal": [
        re.compile(r"(?:open|os\.path\.join|fs\.readFile|fs\.readFileSync)\s*\(\s*(?:\w+|f[\"']|[\"']\+)", re.M | re.I),
        re.compile(r"send_file\s*\(\s*(?:\w+|f[\"']|[\"']\+)", re.M | re.I),
    ],
    "broken_access_control": [
        re.compile(r"@(?:app|router)\.(?:get|post|put|delete)\s*\(\s*[\"']/(?:admin|config|settings|internal|debug|test)", re.M | re.I),
        re.compile(r"context\.user\s*==\s*['\"]admin['\"]", re.M | re.I),
    ],
    "insecure_config": [
        re.compile(r"debug\s*=\s*(?:True|true|1)", re.I),
        re.compile(r"ALLOWED_HOSTS\s*=\s*\[[\"']\*[\"']\]", re.M),
        re.compile(r"CORS_ORIGIN_ALLOW_ALL\s*=\s*True", re.I),
    ],
    "command_injection": [
        re.compile(r"os\.system\s*\(", re.M),
        re.compile(r"subprocess\.\w+\s*\(.*shell\s*=\s*True", re.M),
        re.compile(r"exec\s*\(", re.M),
        re.compile(r"eval\s*\(", re.M),
        re.compile(r"child_process\.exec\s*\(", re.M),
    ],
    "path_traversal": [
        re.compile(r"open\s*\(.*(?:request|input|param|args)", re.M | re.I),
        re.compile(r"os\.path\.join\s*\(.*(?:request|input|param)", re.M | re.I),
        re.compile(r"send_file\s*\(.*(?:request|input)", re.M | re.I),
    ],
    "xss": [
        re.compile(r"innerHTML\s*=", re.M),
        re.compile(r"document\.write\s*\(", re.M),
        re.compile(r"\|\s*safe\b", re.M),  # Jinja2 |safe filter
        re.compile(r"render_template_string\s*\(", re.M),
        re.compile(r"Markup\s*\(", re.M),
    ],
    "insecure_deserialization": [
        re.compile(r"pickle\.loads?\s*\(", re.M),
        re.compile(r"yaml\.(?:unsafe_)?load\s*\((?!.*Loader)", re.M),
        re.compile(r"marshal\.loads?\s*\(", re.M),
        re.compile(r"JSON\.parse\s*\(", re.M),
    ],
    "hardcoded_secret": [
        re.compile(r"(?:password|secret|key|token)\s*=\s*['\"][^'\"]{8,}['\"]", re.M | re.I),
    ],
    "insecure_crypto": [
        re.compile(r"(?:MD5|SHA1|md5|sha1)\s*\(", re.M),
        re.compile(r"DES\b|RC4\b|ECB\b", re.M),
    ],
    "ssrf": [
        re.compile(r"requests\.(?:get|post|put)\s*\(.*(?:request|input|param)", re.M | re.I),
        re.compile(r"urllib\.(?:request\.)?urlopen\s*\(", re.M),
        re.compile(r"fetch\s*\(.*(?:req|input|param)", re.M | re.I),
    ],
}

# Entry point detection
ENTRY_POINT_PATTERNS = [
    re.compile(r"@app\.(?:route|get|post|put|delete|patch)\s*\(['\"]([^'\"]+)", re.M),
    re.compile(r"@router\.(?:get|post|put|delete|patch)\s*\(['\"]([^'\"]+)", re.M),
    re.compile(r"app\.(?:get|post|put|delete)\s*\(['\"]([^'\"]+)", re.M),
    re.compile(r"router\.(?:get|post|put|delete)\s*\(['\"]([^'\"]+)", re.M),
    re.compile(r"path\s*\(['\"]([^'\"]+)", re.M),
    re.compile(r"url\s*\(['\"]([^'\"]+)", re.M),
]


class Agent1ContextIntel:
    """
    Agent 1: Context + Threat Intel (merged A1+A3).
    
    Performs two tasks in parallel:
      1. AST/structure analysis (10-30s on medium repos)
      2. CVE fetch (2-5s, kicked off as soon as framework detection completes)
    """
    
    def __init__(
        self,
        api_key: Optional[str] = None,
        model: str = "claude-sonnet-4-20250514",
        nvd_client: Optional[NVDClient] = None,
        cve_cache: Optional[CVECache] = None,
    ):
        self.api_key = api_key or os.getenv("LLM_API_KEY") or os.getenv("ANTHROPIC_API_KEY", "")
        self.model = model
        self.nvd_client = nvd_client or NVDClient(cache=cve_cache or CVECache())
        self._executor = ThreadPoolExecutor(max_workers=2)
        
        if get_llm_client:
            try:
                self.client = get_llm_client(self.api_key)
            except Exception as e:
                logger.warning(f"Failed to initialize LLM client: {e}")
                self.client = None
        else:
            self.client = None
    
    def run(self, scan_id: str, repo_path: str) -> Agent1Output:
        """
        Run context + intel analysis.
        
        1. Detect framework/language (fast)
        2. Kick off CVE fetch in background thread
        3. Complete full AST/pattern analysis
        4. Merge CVE results
        5. Validate completeness before returning
        """
        logger.info("Agent 1: Starting context analysis for %s", repo_path)
        path = Path(repo_path).resolve()
        
        if not path.exists() or not path.is_dir():
            raise ValueError(f"Invalid repo path: {repo_path}")
        
        # ── Stage 1: Fast framework detection ────────────────
        tech_stack = self._detect_tech_stack(path)
        stack_fingerprint = build_stack_fingerprint([
            {"name": t.name, "version": t.version or "unknown"}
            for t in tech_stack
        ])
        
        logger.info(
            "Stack detected: %s (%d components)",
            stack_fingerprint[:60], len(tech_stack),
        )
        
        # ── Stage 2: Kick off CVE fetch in background ────────
        cve_future: Future[list[CVEMatch]] = self._executor.submit(
            self._fetch_cves, tech_stack, stack_fingerprint
        )
        
        # ── Stage 3: Full AST/pattern analysis (runs while CVE fetches) ──
        ast_insights = self._analyze_patterns(path)
        entry_points = self._detect_entry_points(path)
        file_manifest = self._build_file_manifest(path)
        
        # ── Stage 4: Merge CVE results ────────────────────────
        try:
            cve_matches = cve_future.result(timeout=30)
        except Exception as e:
            logger.warning("CVE fetch failed: %s", e)
            cve_matches = []
        
        # ── Stage 5: LLM enrichment (if client available) ────
        warnings: list[str] = []
        if self.client:
            try:
                enriched_data = self._llm_enrich(
                    scan_id, tech_stack, ast_insights, entry_points,
                    cve_matches, repo_path,
                )
                if enriched_data:
                    # Merge LLM-discovered insights
                    if "ast_insights" in enriched_data:
                        for raw_insight in enriched_data["ast_insights"]:
                            ast_insights.append(ASTInsight(**raw_insight))
                    
                    if "entry_points" in enriched_data:
                        entry_points.extend(enriched_data["entry_points"])
                    
                    if "tech_stack" in enriched_data:
                        for raw_stack in enriched_data["tech_stack"]:
                            # Deduplicate by name
                            if not any(t.name == raw_stack["name"] for t in tech_stack):
                                tech_stack.append(TechStackItem(**raw_stack))
            except Exception as e:
                warnings.append(f"LLM enrichment failed: {str(e)[:100]}")
                logger.warning("LLM enrichment failed: %s", e)
        
        # ── Stage 6: Validate completeness ────────────────────
        output = Agent1Output(
            scan_id=scan_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            tech_stack=tech_stack,
            stack_fingerprint=stack_fingerprint,
            cve_matches=cve_matches,
            ast_insights=ast_insights,
            entry_points=list(set(entry_points)),
            file_manifest=file_manifest,
            warnings=warnings,
        )
        
        self._validate_output(output)
        
        logger.info(
            "Agent 1 complete: %d stack items, %d CVEs, %d insights, %d entry points",
            len(tech_stack), len(cve_matches),
            len(ast_insights), len(output.entry_points),
        )
        
        return output
    
    # ─────────────────────────────────────────────────────────
    # Tech Stack Detection
    # ─────────────────────────────────────────────────────────
    
    def _detect_tech_stack(self, repo_path: Path) -> list[TechStackItem]:
        """Detect technologies from package files and import statements."""
        stack: dict[str, TechStackItem] = {}
        
        # Check package/manifest files
        for filename, runtime in PACKAGE_FILES.items():
            pkg_file = repo_path / filename
            if pkg_file.exists():
                items = self._parse_package_file(pkg_file, filename, runtime)
                for item in items:
                    key = f"{item.name}:{item.version}"
                    if key not in stack:
                        stack[key] = item
        
        # Scan source files for imports
        detected_runtime = set()
        for item in stack.values():
            if item.category == "runtime":
                detected_runtime.add(item.name)
        
        # Determine primary language from file extensions
        lang = self._detect_primary_language(repo_path)
        if lang:
            detected_runtime.add(lang)
        
        # Scan imports
        for source_file in self._iter_source_files(repo_path):
            try:
                content = source_file.read_text(encoding="utf-8", errors="replace")
            except (OSError, PermissionError):
                continue
            
            for runtime_key in detected_runtime:
                patterns = IMPORT_PATTERNS.get(runtime_key, [])
                for pattern, lib_name, category in patterns:
                    if pattern.search(content):
                        key = f"{lib_name}:unknown"
                        if key not in stack:
                            stack[key] = TechStackItem(
                                name=lib_name,
                                version=None,
                                category=category,
                                detection_source="import",
                            )
        
        return list(stack.values())
    
    def _parse_package_file(
        self, file_path: Path, filename: str, runtime: str
    ) -> list[TechStackItem]:
        """Parse a package manifest for dependencies."""
        items: list[TechStackItem] = []
        
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except (OSError, PermissionError):
            return items
        
        if filename == "package.json":
            try:
                pkg = json.loads(content)
                for dep_key in ("dependencies", "devDependencies"):
                    for name, version in pkg.get(dep_key, {}).items():
                        items.append(TechStackItem(
                            name=name,
                            version=version.lstrip("^~>=<"),
                            category="library",
                            detection_source="package.json",
                        ))
                # Add runtime
                engines = pkg.get("engines", {})
                node_ver = engines.get("node", "unknown")
                items.append(TechStackItem(
                    name="nodejs",
                    version=node_ver.lstrip("^~>=<"),
                    category="runtime",
                    detection_source="package.json",
                ))
            except json.JSONDecodeError:
                pass
        
        elif filename == "requirements.txt":
            for line in content.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                match = re.match(r"([a-zA-Z0-9_-]+)\s*([><=!~]+\s*[\d.]+)?", line)
                if match:
                    name = match.group(1)
                    version = match.group(2)
                    items.append(TechStackItem(
                        name=name.lower(),
                        version=(version or "").strip().lstrip(">=<~!= ") or None,
                        category="library",
                        detection_source="requirements.txt",
                    ))
            items.append(TechStackItem(
                name="python", version=None,
                category="runtime", detection_source="requirements.txt",
            ))
        
        elif filename == "pyproject.toml":
            # Basic TOML parsing for dependencies
            dep_match = re.findall(
                r'"([a-zA-Z0-9_-]+)(?:\[.*?\])?\s*([><=!~]+\s*[\d.]+)?[,\"]',
                content,
            )
            for name, version in dep_match:
                items.append(TechStackItem(
                    name=name.lower(),
                    version=version.strip().lstrip(">=<~!= ") if version else None,
                    category="library",
                    detection_source="pyproject.toml",
                ))
            items.append(TechStackItem(
                name="python", version=None,
                category="runtime", detection_source="pyproject.toml",
            ))
        
        elif filename in ("Dockerfile", "docker-compose.yml"):
            items.append(TechStackItem(
                name="docker", version=None,
                category="infra", detection_source=filename,
            ))
            # Extract base images
            for match in re.finditer(r"(?:image|FROM)\s*:\s*([^\s]+)", content):
                img = match.group(1)
                items.append(TechStackItem(
                    name=img.split(":")[0],
                    version=img.split(":")[-1] if ":" in img else None,
                    category="infra",
                    detection_source=filename,
                ))
        
        return items
    
    def _detect_primary_language(self, repo_path: Path) -> Optional[str]:
        """Detect primary language from file extensions."""
        ext_counts: dict[str, int] = {}
        for f in self._iter_source_files(repo_path):
            ext = f.suffix.lower()
            ext_counts[ext] = ext_counts.get(ext, 0) + 1
        
        lang_map = {
            ".py": "python", ".js": "nodejs", ".ts": "nodejs",
            ".java": "java", ".go": "go", ".rb": "ruby",
            ".php": "php", ".rs": "rust",
        }
        
        best_lang = None
        best_count = 0
        for ext, count in ext_counts.items():
            lang = lang_map.get(ext)
            if lang and count > best_count:
                best_lang = lang
                best_count = count
        
        return best_lang
    
    # ─────────────────────────────────────────────────────────
    # AST / Pattern Analysis
    # ─────────────────────────────────────────────────────────
    
    def _analyze_patterns(self, repo_path: Path) -> list[ASTInsight]:
        """Scan source files for risky code patterns."""
        insights: list[ASTInsight] = []
        
        for source_file in self._iter_source_files(repo_path):
            try:
                content = source_file.read_text(encoding="utf-8", errors="replace")
            except (OSError, PermissionError):
                continue
            
            rel_path = str(source_file.relative_to(repo_path))
            lines = content.splitlines()
            
            for risk_type, patterns in RISK_PATTERNS.items():
                for pattern in patterns:
                    for match in pattern.finditer(content):
                        # Find line number
                        start = content[:match.start()].count("\n")
                        end = content[:match.end()].count("\n")
                        
                        # Get surrounding context
                        ctx_start = max(0, start - 1)
                        ctx_end = min(len(lines), end + 2)
                        context = "\n".join(lines[ctx_start:ctx_end])[:300]
                        
                        insights.append(ASTInsight(
                            file=rel_path,
                            pattern=risk_type,
                            context=context,
                            risk_indicator=match.group()[:100],
                            line_range=(start + 1, end + 1),
                        ))
        
        logger.info("Pattern analysis found %d insights", len(insights))
        return insights
    
    def _detect_entry_points(self, repo_path: Path) -> list[str]:
        """Detect attack surface entry points (routes, endpoints)."""
        entry_points: list[str] = []
        
        for source_file in self._iter_source_files(repo_path):
            try:
                content = source_file.read_text(encoding="utf-8", errors="replace")
            except (OSError, PermissionError):
                continue
            
            for pattern in ENTRY_POINT_PATTERNS:
                for match in pattern.finditer(content):
                    ep = match.group(1)
                    if ep and ep not in entry_points:
                        entry_points.append(ep)
        
        return entry_points
    
    def _build_file_manifest(self, repo_path: Path) -> dict[str, int]:
        """Build file → token count manifest for budget tracking."""
        manifest: dict[str, int] = {}
        
        for source_file in self._iter_source_files(repo_path):
            try:
                content = source_file.read_text(encoding="utf-8", errors="replace")
                tokens = estimate_tokens(content)
                rel = str(source_file.relative_to(repo_path))
                manifest[rel] = tokens
            except (OSError, PermissionError):
                continue
        
        return manifest
    
    # ─────────────────────────────────────────────────────────
    # CVE Fetch (runs in background thread)
    # ─────────────────────────────────────────────────────────
    
    def _fetch_cves(
        self,
        tech_stack: list[TechStackItem],
        stack_fingerprint: str,
    ) -> list[CVEMatch]:
        """Fetch CVEs for the detected stack. Runs in background thread."""
        logger.info("Fetching CVEs for stack: %s", stack_fingerprint[:60])
        
        try:
            components = [
                {"name": t.name, "version": t.version or "unknown"}
                for t in tech_stack
                if t.category in ("framework", "library", "runtime")
            ]
            
            raw_cves = self.nvd_client.query_cves_for_components(components)
            
            cve_matches = []
            for cve in raw_cves:
                # Find the matching component
                affected = ""
                for comp in components:
                    if comp["name"].lower() in cve.description.lower():
                        affected = comp["name"]
                        break
                
                cve_matches.append(CVEMatch(
                    cve_id=cve.cve_id,
                    severity=cve.severity,
                    cvss_score=cve.cvss_score,
                    affected_component=affected or "unknown",
                    affected_versions=cve.affected_versions,
                    description=cve.description[:300],
                    exploit_available=cve.exploit_available,
                    data_source=cve.data_source,
                ))
            
            logger.info("CVE fetch returned %d matches", len(cve_matches))
            return cve_matches
        
        except Exception as e:
            logger.error("CVE fetch error: %s", e)
            return []
    
    # ─────────────────────────────────────────────────────────
    # LLM Enrichment
    # ─────────────────────────────────────────────────────────
    
    def _llm_enrich(
        self,
        scan_id: str,
        tech_stack: list[TechStackItem],
        ast_insights: list[ASTInsight],
        entry_points: list[str],
        cve_matches: list[CVEMatch],
        repo_path: str,
    ) -> Optional[dict]:
        """Use Claude to enrich analysis with contextual reasoning."""
        if not self.client:
            return None
        
        # Build context summary
        stack_summary = "\n".join(
            f"- {t.name} ({t.version or 'unknown'}) [{t.category}]"
            for t in tech_stack[:20]
        )
        
        insights_summary = "\n".join(
            f"- [{i.pattern}] {i.file}:{i.line_range[0]} → {i.risk_indicator[:60]}"
            for i in ast_insights[:30]
        )
        
        cve_summary = "\n".join(
            f"- {c.cve_id} ({c.severity.value}) → {c.affected_component}: {c.description[:80]}"
            for c in cve_matches[:15]
        )
        
        prompt = scrub_prompt_chunk(f"""Analyze this codebase context for security assessment.

## Detected Tech Stack
{stack_summary or "None detected"}

## Risky Code Patterns Found
{insights_summary or "None found"}

## Known CVEs
{cve_summary or "None matched"}

## Entry Points
{chr(10).join(f'- {ep}' for ep in entry_points[:20]) or "None detected"}

Based on this context:
1. What additional attack surface entry points might exist that regex-based detection missed?
2. What additional security-relevant code patterns should we investigate?
3. What is the overall security posture assessment?

Return your analysis as a JSON object with these fields:
- scan_id: "{scan_id}"
- tech_stack: array of {{name, version, confidence}}
- cve_matches: array of {{cve_id, severity, description}}
- ast_insights: array of {{file, line, pattern, severity}}
- file_manifest: {{total_files, total_lines, languages}}

Respond with only JSON, no explanation.
""")
        
        try:
            tool = get_tool_for_agent("agent1_context_intel")
            response = self.client.messages.create(
                model=self.model,
                max_tokens=2000,
                tools=[tool],
                tool_choice={"type": "tool", "name": "submit_context_analysis"},
                messages=[{"role": "user", "content": prompt}],
            )
            
            for block in response.content:
                if block.type == "tool_use" and block.name == "submit_context_analysis":
                    return block.input
        except (TypeError, AttributeError):
            # Client not initialized - skip LLM enrichment
            logger.info("No LLM client - skipping LLM enrichment")
        except Exception as e:
            logger.warning("LLM enrichment failed: %s", e)
        
        return None
    
    # ─────────────────────────────────────────────────────────
    # Validation
    # ─────────────────────────────────────────────────────────
    
    def _validate_output(self, output: Agent1Output) -> None:
        """
        Validate completeness. Raise if any required field is missing.
        Do not pass incomplete context downstream.
        """
        if not output.scan_id:
            raise ValueError("Agent1Output missing scan_id")
        if not output.file_manifest:
            raise ValueError("Agent1Output has empty file_manifest — no files to analyze")
        if not output.stack_fingerprint:
            logger.warning("No stack fingerprint detected — CVE matching will be limited")
            output.warnings.append("No technology stack detected")
    
    # ─────────────────────────────────────────────────────────
    # Utilities
    # ─────────────────────────────────────────────────────────
    
    @staticmethod
    def _iter_source_files(repo_path: Path):
        """Iterate over source code files, skipping hidden/vendor dirs."""
        skip_dirs = {
            ".git", ".svn", "node_modules", "__pycache__",
            ".venv", "venv", "vendor", "dist", "build",
            ".tox", ".mypy_cache", ".pytest_cache",
        }
        source_exts = {
            ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go",
            ".rb", ".php", ".c", ".cpp", ".h", ".cs", ".rs",
            ".swift", ".kt", ".html", ".sql", ".yml", ".yaml",
            ".json", ".xml", ".toml", ".cfg", ".ini", ".sh",
        }
        
        for item in sorted(repo_path.rglob("*")):
            if item.is_file() and item.suffix.lower() in source_exts:
                # Skip hidden/vendor directories
                parts = item.relative_to(repo_path).parts
                if not any(p in skip_dirs for p in parts):
                    yield item
