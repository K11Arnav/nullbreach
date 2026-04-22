# nullbreach / nullbreach

> 🛡️ Autonomous Pentest Agent System — 6-agent agentic pipeline for vulnerability discovery, exploitation, and remediation.

## Overview

**nullbreach** ingests a codebase (ZIP or Git repo), autonomously identifies vulnerabilities using static + dataflow analysis and threat intelligence, surfaces a ranked interactive triage, attempts exploits in a sandboxed environment with Chain-of-Thought reasoning, generates minimal patches with break-risk analysis, and validates fixes with a delta-aware audit report.

## Architecture

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│  Pre-flight  │────▶│   Agent 1    │────▶│   Agent 2    │
│  Validation  │     │ Context+Intel│     │ Vuln Analyst │
└──────────────┘     └──────────────┘     └──────┬───────┘
                                                  │
                                           ┌──────▼───────┐
                                           │ Human Triage │
                                           └──────┬───────┘
                                                  │
                      ┌───────────────────────────▼───────┐
                      │                                   │
                ┌─────▼──────┐     ┌──────────────┐      │
            ┌──▶│  Agent 3   │────▶│   Agent 4    │──────┤
            │   │  Strategy  │     │  Executor    │      │
            │   └────────────┘     └──────┬───────┘      │
            │                             │ retry?       │
            └─────────────────────────────┘              │
                                                  ┌──────▼───────┐
                                                  │   Agent 5    │
                                                  │ Patch Gen    │
                                                  └──────┬───────┘
                                                         │
                                                  ┌──────▼───────┐
                                                  │   Agent 6    │
                                                  │  Validator   │
                                                  └──────────────┘
```

## Quick Start

```bash
# Install
pip install -e ".[dev]"

# Scan a repo
nullbreach scan /path/to/repo --max-loops 5

# Resume a scan
nullbreach scan /path/to/repo --resume <scan-id>

# View history
nullbreach history

# View report
nullbreach report <scan-id>
```

## Configuration

Copy `.env.example` to `.env` and configure:

```bash
cp .env.example .env
```

Key settings:
- `ANTHROPIC_API_KEY` — Required for LLM reasoning
- `MEMORY_BACKEND` — `sqlite` (dev) or `redis` (prod)
- `MAX_EXPLOIT_LOOPS` — Cap on Agent4 → Agent3 retry loops
- `AUTO_APPROVE` — Skip human gates (⚠️ use with caution)

## Sandbox Setup

The exploit sandbox uses Docker Compose with network isolation:

```bash
cd sandbox
docker compose up -d
```

**Hard rules:**
- No host volume mounts
- No privileged mode
- Internal network only (no internet from sandbox)

## Project Structure

```
nullbreach/
├── preflight/          # Zip bomb check, symlink flattening, secret scrubbing
├── agents/             # 6 autonomous agents
├── tools/              # Typed wrappers: Semgrep, Bandit, CodeQL, Nmap, httpx
├── memory/             # Attack memory (SQLite/Redis) + scan history
├── graph/              # LangGraph pipeline with Agent4→Agent3 loop
├── gate/               # Human approval gate with audit logging
├── schemas/            # Pydantic models + Anthropic tool schemas
├── sandbox/            # Docker Compose (network-isolated)
├── cache/              # TTL-cached CVE lookups
├── cli/                # Click + Rich CLI
└── tests/              # Test suite
```

## Tech Stack

| Layer | Choice |
|---|---|
| Agent Orchestration | Python + LangGraph |
| LLM Backbone | Claude Sonnet 4 (Anthropic) |
| Static Analysis | Semgrep, Bandit, CodeQL |
| Exploit Execution | httpx, nmap |
| Threat Intel | NVD API, OSV.dev |
| Memory Store | Redis (prod) / SQLite (dev) |
| Secret Detection | detect-secrets |
| Sandbox | Docker Compose (internal network) |

## License

MIT
