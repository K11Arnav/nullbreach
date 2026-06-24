"""
cli/main.py — Session 15: nullbreach CLI Entry Point (Phase 3)

Usage:
  nullbreach scan <repo_path_or_zip>
    [--max-loops 5]
    [--resume <scan-id>]        # resume interrupted scan from last checkpoint
    [--delta <previous-report>] # explicitly compare against a prior report
    [--sandbox-check]           # verify sandbox connectivity before starting
  nullbreach history [--repo <path>]
  nullbreach report <scan-id>
  nullbreach audit [--limit 50]

NOTE: --auto-approve-low-risk removed by design — all gates are human-gated.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import traceback
import uuid
import zipfile
import shutil
import tempfile
from pathlib import Path

import click
from dotenv import load_dotenv
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from backend.services.memory.scan_history import ScanHistory
from backend.services.preflight.validator import validate_repo
from backend.services.preflight.secret_scrubber import scrub_directory, reset_redaction_log
from backend.models.agent_outputs import PreflightConfig

console = Console()
load_dotenv()


def setup_logging(level: str = "INFO", log_file: str = "cyber_sentry.log"):
    """Configure logging."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(log_file),
        ],
    )


def _resolve_repo(repo: str) -> str:
    """
    Resolve repo argument — supports directories and ZIP files.

    If repo is a ZIP, extract to a temp directory and return the path.
    """
    path = Path(repo)

    if path.is_dir():
        return str(path.resolve())

    if path.is_file() and path.suffix.lower() == ".zip":
        console.print(f"[cyan]Extracting ZIP: {path.name}[/cyan]")

        # Check for zip bomb
        from backend.services.preflight.validator import check_zip_bomb
        check_zip_bomb(
            path,
            max_uncompressed_mb=int(os.getenv("MAX_UNCOMPRESSED_MB", "500")),
        )

        # Extract to temp
        extract_dir = Path(tempfile.mkdtemp(prefix="nullbreach-"))
        with zipfile.ZipFile(path, "r") as zf:
            zf.extractall(extract_dir)

        # If ZIP contains a single top-level directory, use that
        children = list(extract_dir.iterdir())
        if len(children) == 1 and children[0].is_dir():
            return str(children[0].resolve())
        return str(extract_dir.resolve())

    raise click.BadParameter(f"'{repo}' is not a directory or ZIP file")


def _verify_sandbox() -> bool:
    """Verify Docker sandbox connectivity."""
    import subprocess

    console.print("[cyan]Verifying sandbox connectivity…[/cyan]")
    try:
        result = subprocess.run(
            ["docker", "info"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode != 0:
            console.print("[red]Docker daemon not running[/red]")
            return False

        # Check if our sandbox network exists
        result = subprocess.run(
            ["docker", "network", "ls", "--format", "{{.Name}}"],
            capture_output=True, text=True, timeout=10,
        )
        console.print("[green]✓ Docker daemon accessible[/green]")

        # Check if the sandbox image is available
        result = subprocess.run(
            ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
            capture_output=True, text=True, timeout=10,
        )
        images = result.stdout.strip().splitlines()
        if any("nullbreach" in img for img in images):
            console.print("[green]✓ Sandbox image found[/green]")
        else:
            console.print(
                "[yellow]⚠ No nullbreach sandbox image found — "
                "exploit replay will build on first run[/yellow]"
            )

        return True

    except FileNotFoundError:
        console.print("[red]Docker not installed[/red]")
        return False
    except subprocess.TimeoutExpired:
        console.print("[red]Docker timeout — is the daemon running?[/red]")
        return False


@click.group()
@click.version_option(version="0.2.0")
def cli():
    """🛡️ nullbreach — Autonomous Pentest Agent System"""
    pass


@cli.command()
@click.argument("repo", type=click.Path(exists=True))
@click.option("--max-loops", default=5, help="Max exploit retry loops")
@click.option(
    "--resume", "resume_scan_id", default=None,
    help="Resume an interrupted scan from its last checkpoint",
)
@click.option(
    "--delta", "delta_report", default=None,
    help="Compare against a prior scan ID for delta reporting",
)
@click.option(
    "--sandbox-check", is_flag=True,
    help="Verify Docker sandbox connectivity before starting",
)
@click.option("--log-level", default="INFO", help="Log level")
@click.option("--backend", default="sqlite", help="Memory backend (sqlite/redis)")
def scan(
    repo: str,
    max_loops: int,
    resume_scan_id: str | None,
    delta_report: str | None,
    sandbox_check: bool,
    log_level: str,
    backend: str,
):
    """🔍 Scan a repository for vulnerabilities."""
    setup_logging(log_level)

    # Resolve repo (supports ZIP)
    try:
        repo_path = _resolve_repo(repo)
    except click.BadParameter as e:
        console.print(f"[red]{e}[/red]")
        return

    console.print(Panel.fit(
        "[bold cyan]nullbreach[/bold cyan] — Autonomous Pentest Agent\n"
        f"Target: [yellow]{repo_path}[/yellow]\n"
        f"Max Loops: {max_loops} | Backend: {backend}\n"
        + (f"Delta Baseline: {delta_report}\n" if delta_report else "")
        + (f"Resuming: {resume_scan_id}\n" if resume_scan_id else ""),
        title="🛡️ nullbreach v0.2",
        border_style="cyan",
    ))

    # ── Sandbox pre-check ─────────────────────────────────────
    if sandbox_check:
        if not _verify_sandbox():
            console.print(
                "[red]Sandbox check failed — aborting. "
                "Run without --sandbox-check to skip.[/red]"
            )
            return
        console.print()

    # ── Initialize / Resume scan ──────────────────────────────
    history = ScanHistory()
    scan_id: str
    resumed = False

    if resume_scan_id:
        from backend.orchestrator.checkpoint_manager import CheckpointManager

        existing = history.get_scan(resume_scan_id)
        if not existing:
            console.print(f"[red]Scan not found: {resume_scan_id}[/red]")
            return

        cm = CheckpointManager(resume_scan_id)
        resume_node = cm.get_resume_node()

        if resume_node:
            scan_id = resume_scan_id
            resumed = True
            console.print(
                f"[green]Resuming scan {scan_id} from [bold]{resume_node}[/bold][/green]"
            )
        else:
            console.print(
                f"[yellow]No checkpoint found for {resume_scan_id} — "
                f"starting fresh[/yellow]"
            )
            scan_id = str(uuid.uuid4())
            history.start_scan(repo_path, scan_id)
    else:
        scan_id = str(uuid.uuid4())
        history.start_scan(repo_path, scan_id)
        console.print(f"[green]New scan:[/green] {scan_id}")

    # ── Phase 1: Pre-flight (skip if resuming past it) ────────
    if not resumed:
        console.print("\n[bold]Phase 1: Pre-flight Validation[/bold]")

        try:
            config = PreflightConfig(
                max_uncompressed_mb=int(os.getenv("MAX_UNCOMPRESSED_MB", "500")),
                max_tokens_per_file=int(os.getenv("MAX_TOKENS_PER_FILE", "8000")),
            )

            with console.status("[cyan]Validating repository..."):
                validation = validate_repo(repo_path, config)

            if not validation.safe:
                console.print("[red]Pre-flight FAILED — aborting[/red]")
                history.fail_scan(scan_id, "Pre-flight validation failed")
                return

            # Display validation stats
            stats_table = Table(title="Pre-flight Results")
            stats_table.add_column("Check", style="cyan")
            stats_table.add_column("Result", style="green")

            for key, value in validation.stats.items():
                stats_table.add_row(key, str(value))

            console.print(stats_table)

            if validation.warnings:
                for w in validation.warnings:
                    console.print(f"  [yellow]⚠ {w}[/yellow]")

            # Secret scrubbing
            with console.status("[cyan]Scrubbing secrets..."):
                reset_redaction_log()
                scrub_result = scrub_directory(repo_path, use_detect_secrets=True)

            if scrub_result["total_redactions"] > 0:
                console.print(
                    f"  [yellow]🔑 Redacted {scrub_result['total_redactions']} "
                    f"secrets from {scrub_result['files_scrubbed']} files[/yellow]"
                )
            else:
                console.print("  [green]✓ No secrets detected[/green]")

        except RuntimeError as e:
            console.print(f"[red]Pre-flight BLOCKED: {e}[/red]")
            history.fail_scan(scan_id, str(e))
            return
        except Exception as e:
            console.print(f"[red]Pre-flight ERROR: {e}[/red]")
            history.fail_scan(scan_id, str(e))
            return

    # ── Phase 2: Agent Pipeline ───────────────────────────────
    console.print("\n[bold]Phase 2: Agent Pipeline[/bold]")

    try:
        from backend.orchestrator.pipeline import build_pipeline, create_initial_state

        pipeline = build_pipeline()
        initial_state = create_initial_state(
            scan_id=scan_id,
            repo_path=repo_path,
            max_loops=max_loops,
            memory_backend=backend,
            checkpoint_enabled=True,
            delta_baseline_scan_id=delta_report,
        )

        # Stream pipeline — no spinner, since nodes emit their own status
        console.print("[dim]Pipeline started — streaming agent output…[/dim]\n")
        config = {"configurable": {"thread_id": scan_id}}
        
        import asyncio
        final_state = asyncio.run(pipeline.ainvoke(initial_state, config=config))

        # ── Display final results ─────────────────────────────
        if final_state.get("completed"):
            console.print(
                "\n[bold green]═══ Pipeline completed successfully ═══[/bold green]"
            )

            agent6 = final_state.get("agent6_output") # Preserve model access if needed
            final_report = final_state.get("final_report", {})
            if final_report:
                console.print(Panel(
                    final_report.get("executive_summary", "Scan complete."),
                    title="[bold green]Final Executive Summary[/bold green]",
                    border_style="green",
                    padding=(1, 2),
                ))

                # Risk score with color
                score = agent6.overall_risk_score
                color = "red bold" if score > 7 else "yellow" if score > 3 else "green"
                console.print(
                    f"\n  Overall Risk Score: [{color}]{score}/10[/{color}]"
                )

                # Loop exit reason
                exit_reason = final_state.get("loop_exit_reason")
                if exit_reason:
                    console.print(
                        f"  Loop Exit Reason:  [dim]{exit_reason}[/dim]"
                    )

                # Duration
                console.print(
                    f"  Scan Duration:     [dim]{agent6.scan_duration_seconds:.1f}s[/dim]"
                )

                # Update history
                try:
                    agent2 = final_state.get("agent2_output")
                    history.complete_scan(
                        scan_id,
                        vulns_found=len(agent2.hypotheses) if agent2 else 0,
                        vulns_fixed=sum(
                            1 for e in agent6.delta_report
                            if e.status == "fixed"
                        ),
                        exploits_successful=len(agent6.replay_results),
                    )
                except Exception as e:
                    logging.warning("Failed to update scan history: %s", e)
        else:
            errors = final_state.get("errors", [])
            console.print(
                "\n[bold red]Pipeline failed or was blocked.[/bold red]"
            )
            for err in errors:
                console.print(f"  [red]✖ {err}[/red]")
            history.fail_scan(scan_id, "; ".join(errors) if errors else "Unknown")

    except Exception as e:
        console.print(f"\n[bold red]Pipeline Execution Error: {e}[/bold red]")
        console.print(f"[dim]{traceback.format_exc()}[/dim]")
        history.fail_scan(scan_id, str(e))
        return

    console.print(f"\n[green]Scan {scan_id} finished ✓[/green]")


@cli.command()
@click.option("--limit", default=50, help="Max results")
def audit(limit: int):
    """📜 View human approval audit log."""
    audit_file = Path("approval_audit.jsonl")
    if not audit_file.exists():
        console.print("[yellow]No audit log found[/yellow]")
        return

    table = Table(title="Human Approval Audit Log")
    table.add_column("Timestamp", style="dim")
    table.add_column("Type", style="cyan")
    table.add_column("ID", style="bold", max_width=20)
    table.add_column("Decision", style="bold")
    table.add_column("Notes", max_width=50)

    count = 0
    with open(audit_file, "r") as f:
        lines = f.readlines()
        for line in reversed(lines):
            if count >= limit:
                break
            try:
                entry = json.loads(line)
                decision = entry.get("decision", "unknown")
                color = "green" if decision in ("exploit", "approved") else "red"

                table.add_row(
                    entry.get("timestamp", "")[:19],
                    entry.get("type", ""),
                    entry.get("request_id", ""),
                    f"[{color}]{decision}[/{color}]",
                    entry.get("notes", "") or "",
                )
                count += 1
            except json.JSONDecodeError:
                continue

    console.print(table)


@cli.command()
@click.option("--repo", default=None, help="Filter by repo path")
@click.option("--limit", default=20, help="Max results")
def history(repo: str | None, limit: int):
    """📋 View scan history."""
    scan_history = ScanHistory()
    scans = scan_history.list_scans(repo_path=repo, limit=limit)

    if not scans:
        console.print("[yellow]No scans found[/yellow]")
        return

    table = Table(title="Scan History")
    table.add_column("Scan ID", style="cyan", max_width=36)
    table.add_column("Status", style="bold")
    table.add_column("Repo", max_width=40)
    table.add_column("Vulns", justify="right")
    table.add_column("Fixed", justify="right")
    table.add_column("Exploits", justify="right")

    for s in scans:
        status_color = {
            "running": "yellow",
            "completed": "green",
            "failed": "red",
        }.get(s.status, "white")

        table.add_row(
            s.scan_id[:36],
            f"[{status_color}]{s.status}[/{status_color}]",
            s.repo_path[-40:],
            str(s.vulns_found),
            str(s.vulns_fixed),
            str(s.exploits_successful),
        )

    console.print(table)


@cli.command()
@click.argument("scan_id")
def report(scan_id: str):
    """📊 View a scan report."""
    scan_history = ScanHistory()
    scan = scan_history.get_scan(scan_id)

    if not scan:
        console.print(f"[red]Scan not found: {scan_id}[/red]")
        return

    console.print(Panel.fit(
        f"Scan ID: [cyan]{scan.scan_id}[/cyan]\n"
        f"Status: {scan.status}\n"
        f"Repo: {scan.repo_path}\n"
        f"Vulnerabilities Found: {scan.vulns_found}\n"
        f"Vulnerabilities Fixed: {scan.vulns_fixed}\n"
        f"Successful Exploits: {scan.exploits_successful}\n"
        f"Report: {scan.report_path or 'N/A'}",
        title="📊 Scan Report",
        border_style="green",
    ))

    # Show checkpoints if available
    from backend.orchestrator.checkpoint_manager import CheckpointManager
    cm = CheckpointManager(scan_id)
    cps = cm.list_checkpoints()

    if cps:
        console.print("\n[bold]Agent Checkpoints:[/bold]")
        cp_table = Table()
        cp_table.add_column("Node", style="cyan")
        cp_table.add_column("Timestamp", style="dim")

        for cp in cps:
            cp_table.add_row(cp["node"], cp["timestamp"][:19])

        console.print(cp_table)


if __name__ == "__main__":
    cli()
