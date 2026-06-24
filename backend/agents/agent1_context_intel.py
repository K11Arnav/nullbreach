"""
agents/agent1_context_intel.py — Session 7: Context + Threat Intel (merged)

Runs Tree-sitter AST walk for structure mapping. As soon as framework
detection completes, kicks off CVE fetch speculatively in a background
thread. Merges both results before returning.

The parallelization is the efficiency gain: AST = 10-30s, CVE = 2-5s.
Running them sequentially was always wasteful.
"""

from __future__ import annotations

import sys
from pathlib import Path
# Fix sys.path to allow standalone execution
sys.path.append(str(Path(__file__).resolve().parent.parent.parent))


import json
import asyncio
import logging
import os
import re
import uuid
from concurrent.futures import ThreadPoolExecutor, Future
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Callable

from backend.services.cache import CVECache, build_stack_fingerprint
from backend.services.preflight.secret_scrubber import scrub_prompt_chunk
from backend.services.preflight.token_limiter import estimate_tokens
from backend.models.agent_outputs import (
    Agent1Output,
    ASTInsight,
    CVEMatch,
    ConfidenceScore,
    Severity,
    TechStackItem,
    get_tool_for_agent,
    RepoSummary,
    REPO_SUMMARY_TOOL,
)
try:
    # Optional dependency path; keep import lazy-friendly so route extraction can run without LLM deps
    from backend.services.tools.dynamic_probes.cerebras_client import call_llm, extract_tool_call, extract_raw_text
except Exception:  # pragma: no cover
    call_llm = None
    extract_tool_call = None
    extract_raw_text = None
from backend.services.tools.nvd_client import NVDClient
try:
    from backend.services.tools.dynamic_probes.fetcher import fetch_all
    from backend.services.tools.dynamic_probes.extractor import extract_probes_from_advisories
    from backend.services.tools.dynamic_probes.probe_cache import probe_cache
except Exception:  # pragma: no cover
    fetch_all = None
    extract_probes_from_advisories = None
    probe_cache = None

try:
    from backend.services.llm_client import get_llm_client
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
        re.compile(r"requests\.(?:get|post|put)\s*\(.*(?:request|input|param)", re.M | re.I),
        re.compile(r"urllib\.(?:request\.)?urlopen\s*\(", re.M),
        re.compile(r"fetch\s*\(.*(?:req|input|param)", re.M | re.I),
    ],
    "path_traversal": [
        re.compile(r"(?:open|os\.path\.join|fs\.readFile|fs\.readFileSync)\s*\(\s*(?:\w+|f[\"']|[\"']\+)", re.M | re.I),
        re.compile(r"send_file\s*\(\s*(?:\w+|f[\"']|[\"']\+)", re.M | re.I),
        re.compile(r"open\s*\(.*(?:request|input|param|args)", re.M | re.I),
        re.compile(r"os\.path\.join\s*\(.*(?:request|input|param)", re.M | re.I),
        re.compile(r"send_file\s*\(.*(?:request|input)", re.M | re.I),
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


ROUTE_PATTERNS = [
    # Flask / FastAPI decorators
    (r'@(?:app|router|blueprint|bp|api)\.(get|post|put|patch|delete|head|options|route)\s*\(\s*["\']([^"\']+)["\']', 'decorator'),
    # FastAPI APIRouter
    (r'@\w+\.(get|post|put|patch|delete|head|options)\s*\(\s*["\']([^"\']+)["\']', 'decorator'),
    # Express.js
    (r'(?:app|router)\.(get|post|put|patch|delete|all|use)\s*\(\s*["\']([^"\']+)["\']', 'express'),
    # Django urls.py — path() and re_path()
    (r'(?:path|re_path)\s*\(\s*["\']([^"\']*)["\']', 'django'),
    # Django url() legacy
    (r'url\s*\(\s*r?["\']([^"\']*)["\']', 'django_legacy'),
    # Spring Boot / Java annotations
    (r'@(?:Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*)?["\']([^"\']+)["\']', 'spring'),
    # Rails routes.rb
    (r'(?:get|post|put|patch|delete|resources?)\s+["\']([^"\']+)["\']', 'rails'),
    # Go chi/gin/echo
    (r'(?:r|router|e|g)\.(GET|POST|PUT|PATCH|DELETE|Handle)\s*\(\s*["\']([^"\']+)["\']', 'go'),
    # Generic: any string that looks like an API path with a verb nearby
    (r'["\']/(api|v\d+)/[^"\']*["\']', 'generic_api_path'),
]


def extract_routes_from_file(file_path: Path, content: str, repo_path: Path) -> list[dict]:
    routes = []
    lines = content.split('\n')
    rel_path = str(file_path.relative_to(repo_path))
    
    for pattern, framework in ROUTE_PATTERNS:
        for match in re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE):
            line_num = content[:match.start()].count('\n') + 1
            # Get the path group — different patterns have it in different groups
            groups = match.groups()
            path = groups[-1]  # path is always the last capture group
            method = groups[0].upper() if len(groups) > 1 else 'ANY'
            
            # Get surrounding context to detect auth middleware
            start_line = max(0, line_num - 3)
            end_line = min(len(lines), line_num + 3)
            context = '\n'.join(lines[start_line:end_line])
            
            auth_indicators = ['auth', 'login_required', 'jwt', 'token', 
                              'authenticate', 'permission', 'require_auth',
                              'Depends(get_current_user)', 'IsAuthenticated']
            has_auth = any(indicator.lower() in context.lower() 
                          for indicator in auth_indicators)
            
            routes.append({
                'method': method,
                'path': path,
                'file': rel_path,
                'line': line_num,
                'auth_required': has_auth,
                'framework_hint': framework,
            })
    return routes


def find_actual_source_root(repo_path: str) -> str:
    """
    Many repos have structure: repo_root/project_name/backend/...
    Walk up to 3 levels deep to find the directory with the most .py or .js files.
    Returns the best candidate root for analysis.
    """
    repo_path = str(Path(repo_path).resolve())
    best_root = repo_path
    best_count = 0

    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [
            d
            for d in dirs
            if not d.startswith(".")
            and d
            not in (
                "venv",
                ".venv",
                "env",
                "node_modules",
                "__pycache__",
                "dist",
                "build",
                ".git",
                "migrations",
                "static",
                "media",
            )
        ]

        depth = root.replace(repo_path, "").count(os.sep)
        if depth > 3:
            continue

        py_count = sum(1 for f in files if f.endswith(".py"))
        js_count = sum(1 for f in files if f.endswith((".js", ".ts")))
        total = py_count + js_count

        if total > best_count:
            best_count = total
            best_root = root

    return best_root


def extract_routes_regex(repo_path: str) -> list[dict]:
    """
    Extract all HTTP routes from the repo.
    Three-layer fallback: FastAPI/Flask decorators → Express patterns → grep.
    Never returns empty without trying all three layers.
    """
    source_root = find_actual_source_root(repo_path)

    routes: list[dict] = []
    seen_signatures: set[str] = set()

    # ── LAYER 1: Python decorator patterns ──────────────────────────────────
    py_route_pattern = re.compile(
        r"@\s*(?:router|app|bp|blueprint|api)\s*\."
        r"(get|post|put|delete|patch|options|head)\s*\("
        r'\s*["\']([^"\']+)["\']',
        re.IGNORECASE,
    )
    flask_route_pattern = re.compile(
        r"@\s*(?:router|app|bp|blueprint|api)\s*\.route\s*\("
        r'\s*["\']([^"\']+)["\']'
        r"(?:.*?methods\s*=\s*\[([^\]]+)\])?",
        re.IGNORECASE | re.DOTALL,
    )
    auth_deps = re.compile(
        r"Depends\s*\(\s*(?:get_current_user|admin_required|"
        r"require_auth|jwt_required|login_required|customer_required|"
        r"verify_token|oauth2_scheme)",
        re.IGNORECASE,
    )
    django_pattern = re.compile(r'path\s*\(\s*["\']([^"\']+)["\']', re.IGNORECASE)

    # Scan from REPO ROOT (not source_root) to catch all routes across backend & frontend
    scan_roots = list({str(Path(repo_path).resolve()), str(Path(source_root).resolve())})
    for scan_root in scan_roots:
      for root, dirs, files in os.walk(scan_root):
        dirs[:] = [
            d
            for d in dirs
            if not d.startswith(".")
            and d not in ("venv", ".venv", "env", "node_modules", "__pycache__", "dist", "build", ".git")
        ]

        for filename in files:
            if not filename.endswith(".py"):
                continue

            filepath = os.path.join(root, filename)
            rel_path = os.path.relpath(filepath, repo_path)

            try:
                content = open(filepath, encoding="utf-8", errors="ignore").read()
                lines = content.splitlines()
            except Exception:
                continue

            for i, line in enumerate(lines):
                m = py_route_pattern.search(line)
                if m:
                    method = m.group(1).upper()
                    path = m.group(2)
                    sig = f"{method}:{path}"
                    if sig in seen_signatures:
                        continue
                    seen_signatures.add(sig)

                    context = "\n".join(lines[i : min(i + 8, len(lines))])
                    auth = bool(auth_deps.search(context))

                    routes.append(
                        {
                            "method": method,
                            "path": path,
                            "file": rel_path,
                            "line": i + 1,
                            "auth_required": auth,
                        }
                    )
                    continue

                fm = flask_route_pattern.search(line)
                if fm:
                    path = fm.group(1)
                    methods_raw = fm.group(2) or "GET"
                    methods = [x.strip().strip('"\'' ).upper() for x in methods_raw.split(",")]
                    for method in methods:
                        sig = f"{method}:{path}"
                        if sig not in seen_signatures:
                            seen_signatures.add(sig)
                            routes.append(
                                {
                                    "method": method,
                                    "path": path,
                                    "file": rel_path,
                                    "line": i + 1,
                                    "auth_required": False,
                                }
                            )
                    continue

                dm = django_pattern.search(line)
                if dm and "urlpatterns" in content:
                    path = dm.group(1)
                    sig = f"ANY:{path}"
                    if sig not in seen_signatures:
                        seen_signatures.add(sig)
                        routes.append(
                            {
                                "method": "ANY",
                                "path": path,
                                "file": rel_path,
                                "line": i + 1,
                                "auth_required": False,
                            }
                        )

    # ── LAYER 2: JavaScript / TypeScript (scan from all roots) ──────────────
    js_route_pattern = re.compile(
        r"(?:router|app|server)\s*\."
        r"(get|post|put|delete|patch|options)\s*\("
        r'\s*["\`]([^"\`\']+)["\`\'"]',
        re.IGNORECASE,
    )

    for scan_root in scan_roots:
      for root, dirs, files in os.walk(scan_root):
        dirs[:] = [
            d
            for d in dirs
            if not d.startswith(".") and d not in ("node_modules", "__pycache__", "dist", "build", ".git", "venv")
        ]
        for filename in files:
            if not filename.endswith((".js", ".ts", ".mjs")):
                continue
            if any(x in filename for x in ("test", "spec", ".min.")):
                continue

            filepath = os.path.join(root, filename)
            rel_path = os.path.relpath(filepath, repo_path)

            try:
                lines = open(filepath, encoding="utf-8", errors="ignore").read().splitlines()
            except Exception:
                continue

            for i, line in enumerate(lines):
                m = js_route_pattern.search(line)
                if m:
                    method = m.group(1).upper()
                    path = m.group(2)
                    sig = f"{method}:{path}"
                    if sig not in seen_signatures:
                        seen_signatures.add(sig)
                        routes.append(
                            {
                                "method": method,
                                "path": path,
                                "file": rel_path,
                                "line": i + 1,
                                "auth_required": False,
                            }
                        )

    # ── LAYER 3: Grep fallback if layers 1+2 produced nothing ────────────────
    if not routes:
        try:
            import subprocess

            result = subprocess.run(
                [
                    "grep",
                    "-rn",
                    r"@\(router\|app\)\.\(get\|post\|put\|delete\|patch\)",
                    source_root,
                    "--include=*.py",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            for line in result.stdout.splitlines()[:50]:
                parts = line.split(":")
                if len(parts) >= 2:
                    routes.append(
                        {
                            "method": "UNKNOWN",
                            "path": parts[1].strip()[:80],
                            "file": os.path.relpath(parts[0], repo_path),
                            "line": 0,
                            "auth_required": False,
                        }
                    )
        except Exception:
            pass

    return routes


def detect_framework(repo_path: str) -> dict:
    """
    Detect framework, language, packages from dependency files.
    Searches up to 3 levels deep.
    """
    result: dict[str, Any] = {
        "framework": "unknown",
        "framework_version": "",
        "language": "unknown",
        "packages": {},
    }

    base = str(Path(repo_path).resolve())

    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in ("venv", ".venv", "env", "node_modules", "__pycache__", ".git")]
        depth = root.replace(base, "").count(os.sep)
        if depth > 3:
            continue

        if "requirements.txt" in files:
            content = open(os.path.join(root, "requirements.txt"), encoding="utf-8", errors="ignore").read()
            result["language"] = "python"
            fw_patterns = [
                (r"fastapi", "FastAPI"),
                (r"flask", "Flask"),
                (r"django", "Django"),
                (r"tornado", "Tornado"),
                (r"starlette", "Starlette"),
                (r"sanic", "Sanic"),
            ]
            for pattern, name in fw_patterns:
                m = re.search(rf"{pattern}[>=<!\s]*([0-9][0-9.]*)?", content, re.IGNORECASE)
                if m:
                    result["framework"] = name
                    result["framework_version"] = m.group(1) or ""
                    break

            for line in content.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    pm = re.match(r"([a-zA-Z0-9_\-]+)\s*[>=<!~^]*([\d.]*)", line)
                    if pm:
                        result["packages"][pm.group(1).lower()] = pm.group(2)
            break

        if "package.json" in files:
            try:
                pkg = json.loads(open(os.path.join(root, "package.json"), encoding="utf-8", errors="ignore").read())
                result["language"] = "javascript"
                deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
                result["packages"] = {k.lower(): v for k, v in deps.items()}

                for pkg_name, fw_name in [
                    ("express", "Express"),
                    ("fastify", "Fastify"),
                    ("next", "Next.js"),
                    ("koa", "Koa"),
                    ("hapi", "@hapi/hapi"),
                    ("nestjs", "NestJS"),
                ]:
                    if pkg_name in deps:
                        result["framework"] = fw_name
                        result["framework_version"] = str(deps[pkg_name]).lstrip("^~>=")
                        break
            except Exception:
                pass
            break

    return result




REPO_SUMMARY_SYSTEM_PROMPT = """You are a senior security architect.
You have been given the ACTUAL structure of a codebase including its routes,
dependencies, and file contents.

Produce a precise semantic summary. Do NOT use generic phrases like
"Generic backend service" or "Web application". Be specific:
- If you see /orders, /products, /customers routes → it's an e-commerce or OMS backend
- If you see /auth/login with JWT → say so explicitly
- If you see database queries → describe what data is stored
- If you see admin-only routes → describe the trust boundary

The user_types field must be derived from actual auth dependencies found in routes:
- If some routes have Depends(admin_required) → ["admin", "authenticated_user"]
- If some routes are public (no Depends) → add "anonymous"

The attack_surface_notes field must be specific and actionable:
- Name the actual dangerous endpoints (e.g. "/auth/login has no rate limiting")
- Name actual sensitive data (e.g. "stores customer PII: name, email, orders")
- Name actual auth mechanisms (e.g. "JWT HS256, secret key from env with weak fallback")

You must call submit_repo_summary. Output nothing else."""


# Type alias for the SSE emit callback
EmitFn = Callable[[str, str, dict], Any]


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
    
    async def run(self, scan_id: str, repo_path: str, emit_fn: Optional[EmitFn] = None) -> Agent1Output:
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
        loop = asyncio.get_event_loop()
        cve_task = loop.run_in_executor(
            self._executor, self._fetch_cves, tech_stack, stack_fingerprint
        )
        
        # Stage 3: Full AST/pattern analysis ──
        ast_insights = self._analyze_patterns(path)
        
        # Route extraction + framework grounding (used by downstream static analysis)
        repo_routes = extract_routes_regex(repo_path)
        framework_info = detect_framework(repo_path)
        source_root = find_actual_source_root(repo_path)

        # Emit route count immediately so the UI updates before Cerebras
        if emit_fn:
            await emit_fn(
                "A1",
                "info",
                {
                    "message": f"Found {len(repo_routes)} routes in {framework_info['framework']} app",
                    "detail": f"Public: {sum(1 for r in repo_routes if not r['auth_required'])} | "
                    f"Auth required: {sum(1 for r in repo_routes if r['auth_required'])}",
                    "payload": {
                        "routes": [f"{r['method']} {r['path']}" for r in repo_routes],
                        "entry_points": [r["path"] for r in repo_routes if not r["auth_required"]],
                        "framework": framework_info["framework"],
                        "framework_version": framework_info["framework_version"],
                        "languages": [framework_info["language"]],
                        "packages": framework_info["packages"],
                        "source_root": os.path.relpath(source_root, repo_path),
                    },
                },
            )
        
        # FIX: include ALL routes in entry_points for accurate surface reporting
        entry_points = [r['path'] for r in repo_routes]
        file_manifest = self._build_file_manifest(path)
        
        # ── Stage 4: Merge CVE results ────────────────────────
        try:
            cve_matches = await asyncio.wait_for(cve_task, timeout=30.0)
        except Exception as e:
            logger.warning("CVE fetch failed: %s", e)
            cve_matches = []
        
        # ── GraphRAG ingestion — runs as side effect, never blocks pipeline ──
        try:
            from backend.services.graph.writer import ingest_scan_results
            from backend.services.graph.schema import init_schema, get_conn

            # Init schema on first run (idempotent)
            init_schema(get_conn())

            # Write everything to graph
            ingest_scan_results(
                scan_id=scan_id,
                cve_matches=[c.__dict__ if hasattr(c, '__dict__') else c for c in cve_matches],
                routes=repo_routes,
                packages=framework_info.get("packages", {}),
            )

            if emit_fn:
                await emit_fn("A1", "info", {
                    "message": f"Graph ingestion complete — {len(cve_matches)} CVEs, {len(repo_routes)} routes written to knowledge graph",
                })
        except Exception as e:
            logger.warning("GraphRAG ingestion failed (non-fatal): %s", e)
            # Never crash the pipeline over graph writes

        # ── Stage 4.5: Generate Repo Summary (NEW) ──────────
        repo_summary = await self._generate_repo_summary(
            repo_path=repo_path,
            scan_id=scan_id,
            emit_fn=emit_fn,
        )

        if repo_summary and emit_fn:
            from dataclasses import asdict
            await emit_fn("A1", "info", {
                "message": "Repository reasoning complete.",
                "payload": asdict(repo_summary)
            })
        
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
            routes=repo_routes,
            entry_points=entry_points,
            framework=framework_info['framework'],
            framework_version=framework_info['framework_version'],
            languages=[framework_info['language']],
            packages=framework_info['packages'],
            file_manifest=file_manifest,
            repo_summary=repo_summary,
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
        temperature: float = 0.0,
        tools: Optional[list] = None,
        tool_choice: Optional[dict] = None,
        **kwargs,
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
        
        prompt, _ = scrub_prompt_chunk(f"""Analyze this codebase context for security assessment.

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

    # ─────────────────────────────────────────────────────────────
    # Repo Summary (NEW)
    # ─────────────────────────────────────────────────────────────

    async def _generate_repo_summary(self, repo_path: str, scan_id: str, emit_fn: Optional[Callable] = None):
        from backend.models.agent_outputs import REPO_SUMMARY_TOOL, RepoSummary
        from backend.services.tools.dynamic_probes.cerebras_client import call_llm, extract_tool_call
        from backend.services.preflight.secret_scrubber import scrub_prompt_chunk

        routes = extract_routes_regex(repo_path)
        framework_info = detect_framework(repo_path)
        source_root = find_actual_source_root(repo_path)

        # Read key files for context (first 2000 chars each)
        key_files_content = []
        for candidate in [
            "main.py",
            "app.py",
            "backend/main.py",
            "src/index.js",
            "src/app.js",
            "app/main.py",
            "server.py",
            "index.py",
        ]:
            full = os.path.join(repo_path, candidate)
            if not os.path.exists(full):
                full = os.path.join(source_root, os.path.basename(candidate))
            if os.path.exists(full):
                try:
                    content = open(full, encoding="utf-8", errors="ignore").read()[:2000]
                    key_files_content.append(f"=== {candidate} ===\n{content}")
                except Exception:
                    pass
                if len(key_files_content) >= 2:
                    break

        # Format route table
        route_table = (
            "\n".join(
                f"  {r['method']:7} {r['path']:45} "
                f"{'[AUTH]' if r['auth_required'] else '[PUBLIC]'} ({r['file']}:{r['line']})"
                for r in routes[:30]
            )
            or "  No routes detected"
        )

        user_msg = (
            f"Framework: {framework_info['framework']} {framework_info['framework_version']}\n"
            f"Language: {framework_info['language']}\n"
            f"Packages: {', '.join(list(framework_info['packages'].keys())[:15])}\n\n"
            f"Routes found ({len(routes)} total):\n{route_table}\n\n"
            f"Key file contents:\n" + "\n\n".join(key_files_content)
        )
        user_msg, _ = scrub_prompt_chunk(user_msg)

        SYSTEM_PROMPT = """You are a senior security architect analyzing a codebase.
Produce a precise semantic summary. Never use vague phrases like
"Generic backend service" or "Web application". Be specific:
- /orders, /products, /customers → order management system
- /auth/login with JWT → say so explicitly
- Admin-only routes → describe that trust boundary
- Database queries → describe what data is stored

user_types must come from actual auth dependencies in the routes.
attack_surface_notes must name specific dangerous endpoints by path.

Call submit_repo_summary only. No prose output."""

        response = await call_llm(
            messages=[{"role": "user", "content": user_msg}],
            system=SYSTEM_PROMPT,
            tools=[REPO_SUMMARY_TOOL],
            tool_choice={"type": "function", "function": {"name": "submit_repo_summary"}},
            max_tokens=1024,
        )
        raw = extract_tool_call(response)
        return RepoSummary(**raw) if raw else None
    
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


async def fetch_dynamic_probes(stack: dict, scan_id: str, emit_fn: Callable) -> list:
    """
    Runs after framework detection. Fetches and extracts dynamic probes.
    Results are cached — repeat scans of same stack don't re-fetch.
    """
    if not probe_cache or not fetch_all or not extract_probes_from_advisories:
        await emit_fn("A1", "warn", {"message": "Dynamic probes disabled (LLM dependencies not installed)"})
        return []

    # Build stack fingerprint for cache key
    stack_name = stack.get('framework') or "unknown"
    stack_version = stack.get('framework_version') or "unknown"
    packages = stack.get("packages", {})
    
    fingerprint_parts = [f"{stack_name}:{stack_version}"]
    for k, v in sorted(packages.items()):
         fingerprint_parts.append(f"{k}:{v}")
    fingerprint = "|".join(fingerprint_parts)

    # Check cache first
    cached = probe_cache.get(fingerprint)
    if cached:
        await emit_fn("A1", "info", {
            "message": f"Dynamic probes: loaded {len(cached)} from cache (stack: {fingerprint[:60]})",
        })
        return cached

    # Fetch live
    await emit_fn("A1", "info", {
        "message": "Fetching live CVE advisories for detected stack...",
    })

    advisories = await fetch_all(stack)
    await emit_fn("A1", "info", {
        "message": f"Found {len(advisories)} advisories (NVD + OSV + GitHub + CISA KEV)",
    })

    if not advisories:
        return []

    await emit_fn("A1", "info", {
        "message": f"Extracting probe patterns from {len(advisories)} advisories via Cerebras...",
    })

    dynamic_probes = await extract_probes_from_advisories(advisories, stack)

    await emit_fn("A1", "info", {
        "message": f"Extracted {len(dynamic_probes)} actionable dynamic probes",
        "payload": {
            "dynamic_probe_count": len(dynamic_probes),
            "advisory_count": len(advisories),
            "families": list({p.family for p in dynamic_probes}),
        }
    })
    
    # Signal each probe for frontend badge update
    for _ in dynamic_probes:
        await emit_fn("A1", "dynamic_probe_found", {})

    # Cache results
    probe_cache.set(fingerprint, dynamic_probes)

    return dynamic_probes


def resolve_path_to_route(file_path: str, routes: list[dict]) -> str:
    """ Maps a file path (or file:line) to a URL route path using discovered routes. """
    clean_path = file_path.split(':')[0]
    
    # Try exact match first
    for r in routes:
        if r.get("file") == clean_path:
            return r.get("path", "/")
    
    # Try basename match (e.g. app.py vs /app.py)
    base = os.path.basename(clean_path)
    for r in routes:
        if os.path.basename(r.get("file", "")) == base:
            return r.get("path", "/")
            
    # Fallback: if it's a known dangerous extension
    if clean_path.endswith(('.php', '.asp', '.aspx', '.jsp')):
        return f"/{os.path.basename(clean_path)}"
        
    return "/"
