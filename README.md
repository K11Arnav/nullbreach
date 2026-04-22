# NULLBREACH: Autonomous Pentest Pipeline

An autonomous, multi-agent pipeline designed for hardened vulnerability assessment, adaptive exploit validation, and forensic patch generation. Built with Python, LangGraph, and a sleek YC-style React frontend.

## Project Structure

```
nullbreach/
├── frontend/           # Sleek React UI (Vite + Inter)
├── backend/            # Core Orchestrator (LangGraph, Guardrails, Preflight)
├── agents/             # Autonomous Agent Implementations (A1-A6)
├── docs/               # Architecture and Design specifications
└── tests/              # Security hardening and functional tests
```

## Features

- **6-Agent Pipeline**: Specialized agents for Context, Analysis, Strategy, Execution, Patching, and Validation.
- **Security Guardrails**: Strict Pydantic validation, payload sanitization, and sandbox enforcement.
- **Adaptive Exploit Rules**: High-confidence automated strategies with human-in-the-loop triage gates.
- **Forensic Reporting**: Multi-agent audit logs with delta-aware regression tracking.
- **Sleek UI**: Minimalist, YC-inspired dashboard for real-time monitoring and triage.

## Getting Started

### Prerequisites

- Python 3.10+
- Node.js 18+
- Anthropic API Key (Claude 3.5 Sonnet recommended)
- Docker (for sandbox execution)

### Backend Setup

1. Navigate to the root: `cd nullbreach`
2. Install dependencies: `pip install -r requirements.txt` (or `pip install -e .`)
3. Configure environment: `cp .env.example .env` (Set `ANTHROPIC_API_KEY`)
4. Run a scan via CLI: `python -m backend.cli.main scan <repo_path>`

### Frontend Setup

1. Navigate to the frontend: `cd frontend`
2. Install dependencies: `npm install`
3. Run development server: `npm run dev`

## Hardening Standards

NULLBREACH enforces strict security standards:
- **Sandbox Checks**: `NULLBREACH_SANDBOX=true` must be set for exploit playback.
- **Payload Stripping**: Malicious shell patterns are blocked at the orchestrator level.
- **Pre-flight flattening**: Symlink escapes and zip-bombs are neutralized during ingestion.

---
© 2024 NULLBREACH. Built for high-integrity security teams.
