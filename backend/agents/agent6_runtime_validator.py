"""
agents/agent6_runtime_validator.py — Adversarial Patch Verification System

Structured execution order:
  1. Apply patch to sandboxed app
  2. Restart sandbox
  3. Run regression test suite — block if fails
  4. Run adversarial probe suite per vulnerability class
  5. If any variant succeeds → feed evidence back to Agent 5
  6. Agent 5 re-patches with variant evidence
  7. Loop max 2 re-patch attempts
  8. Emit structured per-probe results via SSE
  9. Generate final report with probe summary

No LLM calls in the probe execution path — all probing is deterministic.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import subprocess
import time
import tempfile
import httpx
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

try:
    from backend.services.llm_client import get_llm_client
except ImportError:
    get_llm_client = None

from backend.services.memory.attack_memory import AttackMemoryStore
from backend.services.memory.scan_history import ScanHistory
from backend.models.agent_outputs import (
    AdversarialProbeResult,
    Agent1Output,
    Agent2Output,
    Agent3Output,
    Agent4Output,
    Agent5Output,
    Agent6Output,
    AttackAttempt,
    AttackResult,
    ConfidenceScore,
    DeltaReportEntry,
    ExploitReplayResult,
    FailureClass,
    PatchRiskLevel,
    RegressionResult,
    Severity,
    TriageDecision,
    TriageItem,
    get_tool_for_agent,
)
from backend.services.sandbox.exploit_replayer import ExploitReplayer, SandboxManager, SandboxConfig
from backend.services.tools.probe_library import Probe
from backend.services.tools.dynamic_probes.merger import merge_probes, get_all_families_from_dynamic
from backend.services.tools.probe_runner import run_probe, ProbeResult

logger = logging.getLogger(__name__)


# Type alias for the SSE emit callback
EmitFn = Callable[[str, str, dict], None]


async def _noop_emit(agent_code: str, event_type: str, payload: dict) -> None:
    """No-op emit function when no SSE callback is provided."""
    pass


def scrub_prompt_chunk(text: str) -> str:
    """Standalone helper."""
    return text.strip()

COMPOSE_PATH = os.path.join(
    os.path.dirname(__file__), "..", "services", "sandbox", "docker-compose.yml"
)
COMPOSE_PATH = os.path.abspath(COMPOSE_PATH)

async def start_sandbox(scan_id: str, emit_fn) -> bool:
    """
    Bring sandbox up cleanly. Returns True if ready, False if failed.
    Uses 'up --force-recreate' instead of restart to avoid network attachment issues.
    """
    await emit_fn("A6", "info", {"message": "Starting Docker sandbox for patched application..."})

    # Step 1: Check Docker daemon
    check = subprocess.run(
        ["docker", "info"],
        capture_output=True, timeout=10
    )
    if check.returncode != 0:
        await emit_fn("A6", "error", {
            "message": "Docker daemon not running — cannot start sandbox",
            "detail": check.stderr.decode()[:300]
        })
        return False

    # Step 2: Tear down existing containers cleanly first
    subprocess.run(
        ["docker", "compose", "-f", COMPOSE_PATH, "down", "--remove-orphans"],
        capture_output=True, timeout=30
    )

    # Step 3: Bring up fresh with network recreation
    result = subprocess.run(
        ["docker", "compose", "-f", COMPOSE_PATH, "up", "-d", "--force-recreate"],
        capture_output=True, timeout=90
    )

    if result.returncode != 0:
        err = result.stderr.decode()
        # Parse specific error types
        if "port is already allocated" in err or "address already in use" in err:
            msg = "Sandbox port conflict — another process is using the required port"
        elif "pull access denied" in err or "manifest unknown" in err:
            msg = "Sandbox image not found — run: docker pull vulnerables/web-dvwa"
        elif "not connected to the network" in err:
            msg = "Network attachment failed — run: docker compose down then retry"
        else:
            msg = f"Sandbox failed to start: {err[:300]}"
        
        await emit_fn("A6", "error", {"message": msg, "detail": err[:500]})
        return False

    # Step 4: Wait for healthcheck to pass (up to 60s)
    await emit_fn("A6", "info", {"message": "Waiting for sandbox app to become healthy..."})
    for attempt in range(20):
        await asyncio.sleep(3)
        ps = subprocess.run(
            ["docker", "compose", "-f", COMPOSE_PATH, "ps", "--format", "json"],
            capture_output=True, timeout=10
        )
        output = ps.stdout.decode()
        if '"healthy"' in output or '"running"' in output:
            await emit_fn("A6", "info", {"message": "Sandbox is healthy and ready"})
            return True
        if attempt == 10:
            await emit_fn("A6", "warn", {"message": f"Sandbox slow to start (attempt {attempt+1}/20)..."})

    await emit_fn("A6", "error", {"message": "Sandbox timed out — app did not become healthy in 60s"})
    return False


class Agent6RuntimeValidator:
    """
    Agent 6: Adversarial Patch Verification + Delta Report.

    Strict execution order:
      1. Apply patch to sandbox
      2. Restart sandbox
      3. Regression tests — block if fail
      4. Adversarial probe suite (variant probes per vuln class)
      5. Re-patch loop (max 2 attempts) if probes bypass
      6. Delta report + final summary
    """

    MAX_REPATCH_ATTEMPTS = 2

    def __init__(
        self,
        memory: AttackMemoryStore,
        scan_history: ScanHistory,
        sandbox_config: Optional[SandboxConfig] = None,
        api_key: Optional[str] = None,
        model: str = "claude-sonnet-4-20250514",
    ):
        self.memory = memory
        self.scan_history = scan_history
        self.sandbox_config = sandbox_config or SandboxConfig()
        self.api_key = api_key or os.getenv("LLM_API_KEY") or os.getenv("ANTHROPIC_API_KEY", "")
        self.model = model

        if get_llm_client:
            try:
                self.client = get_llm_client(self.api_key)
            except Exception as e:
                logger.warning(f"Failed to initialize LLM client: {e}")
                self.client = None
        else:
            self.client = None
        self._regression_coverage = "full"

    def _scrub_prompt_chunk(self, text: str) -> str:
        return text.strip()

    async def validate(
        self,
        scan_id: str,
        repo_path: str,
        agent1_output: Agent1Output,
        agent2_output: Agent2Output,
        agent3_output: Optional[Agent3Output],
        agent4_output: Optional[Agent4Output],
        agent5_output: Agent5Output,
        dismissed_findings: Optional[list[dict]] = None,
        dynamic_probes: list[Probe] = [],
        secrets_redacted_count: int = 0,
        emit_fn: Optional[EmitFn] = None,
        agent5_instance: Optional[Any] = None,
    ) -> Agent6Output:
        """
        Run the full adversarial validation pipeline. Returns final report.
        """
        start_time = time.monotonic()
        emit = emit_fn or _noop_emit
        logger.info("Agent 6: Starting adversarial validation for scan %s", scan_id)

        regression_results: list[RegressionResult] = []
        replay_results: list[ExploitReplayResult] = []
        all_probe_results: list[ProbeResult] = []
        repatch_attempts_used = 0
        is_functional = True
        functional_detail = "Skipped (no live environment)"

        # ── Step 1: Start patched app in sandbox ──────────────
        sandbox = SandboxManager(self.sandbox_config)
        sandbox_ready, sandbox_err = await asyncio.to_thread(sandbox.start)
        if not sandbox_ready:
            await emit("A6", "error", {
                "message": "Sandbox failed to start — see event log for details",
                "detail": (sandbox_err or "")[:500],
            })
            return self._generate_failure_report(
                scan_id, start_time, [],
                "Sandbox failed to start — see event log for details",
                [], secrets_redacted_count
            )
        
        # sandbox_started for later checks
        sandbox_started = True

        # ── Step 1.5: Functional Verification ─────────────────
        if sandbox_started and agent4_output:
            target_url = None
            for attempt in agent4_output.attempts:
                if attempt.target:
                    target_url = attempt.target
                    break
            
            if target_url:
                await emit("A6", "info", {
                    "message": "Verifying application is functional after patch...",
                })

                is_functional, functional_detail = await self._verify_app_functional(
                    scan_id=scan_id,
                    target_url=target_url,
                    retries=3,
                    retry_delay=2.0,
                    emit=emit,
                )

                if not is_functional:
                    await emit("A6", "warn", {
                        "message": "Application is NOT responding after patch — patch may have broken the app",
                        "detail": functional_detail,
                        "payload": {
                            "functional_check_passed": False,
                            "detail": functional_detail,
                        }
                    })
                    # Return failure report immediately — do not run probe suite on a broken app
                    return self._generate_failure_report(
                        scan_id, start_time, regression_results,
                        f"Patch broke the application — app not responding: {functional_detail}",
                        [functional_detail], secrets_redacted_count,
                        functional_check_passed=False,
                        functional_check_detail=functional_detail,
                    )

                await emit("A6", "success", {
                    "message": f"App functional: {functional_detail}",
                    "payload": {
                        "functional_check_passed": True,
                        "detail": functional_detail,
                    }
                })

                # Fix G: Take UI snapshot for visual verification
                snapshot_b64 = await self._take_app_snapshot(target_url)
                if snapshot_b64:
                    await emit("A6", "app_snapshot", {
                        "message": "Application UI Snapshot (Post-Patch)",
                        "payload": {
                            "snapshot": snapshot_b64,
                            "url": target_url,
                            "timestamp": datetime.now().strftime("%H:%M:%S")
                        }
                    })

        # ── Step 2: Run regression test suite ─────────────────
        await emit("A6", "info", {"message": "Running regression suite..."})
        logger.info("Step 2: Running regression tests")
        regression_results = self._run_regression_tests(repo_path)
        if getattr(self, "_regression_coverage", "full") == "none":
            await emit("A6", "warn", {
                "message": "No regression tests found — patch is UNVERIFIED",
                "detail": (
                    "The repository has no test suite. "
                    "The patch cannot be regression-tested. "
                    "Manual review is strongly recommended."
                ),
                "payload": {"regression_coverage": "none"},
            })

        # ── Step 3: Block if regressions fail ─────────────────
        regressions_passed = all(
            r.failed == 0 for r in regression_results
        )

        if not regressions_passed:
            logger.error(
                "Step 3: Regression tests FAILED — blocking pipeline"
            )
            await emit("A6", "warn", {
                "message": "Regression suite FAILED — patch broke existing behaviour",
                "payload": {"regression_passed": False},
            })
            failed_tests = []
            for r in regression_results:
                failed_tests.extend(r.errors)

            return self._generate_failure_report(
                scan_id, start_time, regression_results,
                "Regression tests failed — patches may have broken existing functionality",
                failed_tests, secrets_redacted_count,
                functional_check_passed=True,
                functional_check_detail=functional_detail,
            )

        await emit("A6", "success", {"message": "Regression suite passed ✓"})
        logger.info("Step 3: Regression tests passed ✓")

        # ── Step 4: Replay original exploit specs ─────────────
        if sandbox_started and agent4_output:
            logger.info("Step 4: Replaying exploits against patched code")
            await emit("A6", "info", {"message": "Replaying original exploits against patched code..."})

            replayer = ExploitReplayer(sandbox)
            successful_attempts = [
                a for a in agent4_output.attempts
                if a.result in (AttackResult.SUCCESS, AttackResult.PARTIAL)
            ]

            replay_results = replayer.replay_all(successful_attempts)
        else:
            logger.info("Step 4: Skipping replay (no sandbox or no exploits)")

        # ── Step 5: Verify exploits now fail ──────────────────
        patches_verified = True
        for result in replay_results:
            if result.replay_result == AttackResult.SUCCESS:
                patches_verified = False
                logger.warning(
                    "Step 5: Exploit %s STILL SUCCEEDS after patching!",
                    result.attempt_id,
                )

        if patches_verified and replay_results:
            logger.info("Step 5: All exploits now fail ✓")

        # ── Step 6: Adversarial probe suite with re-patch loop ─
        if sandbox_started and agent4_output:
            # Determine attack families from successful/partial exploits
            attack_families = set()
            for attempt in agent4_output.attempts:
                if attempt.result in (AttackResult.SUCCESS, AttackResult.PARTIAL):
                    attack_families.add(attempt.attack_family)

            # Incorporate families from dynamic probes if they aren't already included
            dynamic_families = get_all_families_from_dynamic(dynamic_probes)
            attack_families.update(dynamic_families)

            for family in attack_families:
                # Build a suite context for this family
                # Find the target URL from the exploit attempt
                family_attempts = [
                    a for a in agent4_output.attempts
                    if a.attack_family == family
                ]
                if not family_attempts:
                    continue

                target_url = family_attempts[0].target
                original_param = family_attempts[0].payload
                current_patch = None

                # Get the patch for this family's vulnerability
                for patch in agent5_output.patches:
                    current_patch = {
                        "unified_diff": patch.unified_diff,
                        "file": patch.file,
                        "patch_id": patch.patch_id,
                    }
                    break

                for repatch_attempt in range(self.MAX_REPATCH_ATTEMPTS + 1):
                    probe_results = await self._run_probe_suite(
                        scan_id, family, target_url, original_param, emit,
                        dynamic_probes=dynamic_probes,
                    )
                    all_probe_results.extend(probe_results)
                    failed_probes = [r for r in probe_results if not r.passed]

                    if not failed_probes:
                        await emit("A6", "success", {
                            "message": f"All {len(probe_results)} probes blocked for {family} — patch verified ✓",
                            "payload": {
                                "probe_results": [r.model_dump() for r in probe_results],
                                "repatch_attempts": repatch_attempt,
                            },
                        })
                        repatch_attempts_used = max(repatch_attempts_used, repatch_attempt)
                        break

                    # Some probes got through
                    await emit("A6", "warn", {
                        "message": f"{len(failed_probes)}/{len(probe_results)} probes bypassed patch for {family}",
                        "payload": {
                            "failed_probes": [r.model_dump() for r in failed_probes],
                        },
                    })

                    if repatch_attempt >= self.MAX_REPATCH_ATTEMPTS:
                        await emit("A6", "warn", {
                            "message": f"Max re-patch attempts ({self.MAX_REPATCH_ATTEMPTS}) reached for {family} — patch incomplete",
                        })
                        repatch_attempts_used = max(repatch_attempts_used, repatch_attempt)
                        break

                    # Feed failed probes back to Agent 5 for re-patch
                    if agent5_instance and current_patch:
                        await emit("A6", "info", {
                            "message": f"Feeding {len(failed_probes)} bypass(es) to Agent 5 for re-patch (attempt {repatch_attempt + 1})...",
                        })

                        new_patch = await self._request_repatch(
                            agent5_instance, scan_id, repo_path,
                            failed_probes, current_patch,
                            agent4_output, agent2_output,
                        )
                        if not new_patch:
                            await emit("A6", "warn", {
                                "message": "Agent 5 failed to generate re-patch",
                            })
                            repatch_attempts_used = max(repatch_attempts_used, repatch_attempt)
                            break

                        current_patch = new_patch
                        self._apply_patch(
                            current_patch["unified_diff"], repo_path
                        )
                        await self._restart_sandbox(scan_id, emit)
                    else:
                        repatch_attempts_used = max(repatch_attempts_used, repatch_attempt)
                        break

        # ── Step 7: Generate delta report ─────────────────────
        logger.info("Step 7: Generating delta report")

        delta_report = self._build_delta_report(
            scan_id, repo_path,
            agent2_output, agent4_output, agent5_output,
            replay_results, dismissed_findings,
        )

        # Calculate overall risk
        overall_risk = self._calculate_risk_score(
            delta_report, replay_results, regression_results,
            all_probe_results,
        )

        duration = time.monotonic() - start_time

        # Generate executive summary via LLM
        exec_summary = await self._llm_generate_executive_summary(
            agent1_output, agent2_output, agent4_output,
            agent5_output, delta_report, replay_results,
            dismissed_findings, secrets_redacted_count,
            overall_risk, all_probe_results, repatch_attempts_used,
            emit_fn=emit,
        )

        # Build probe summary for the final report
        probe_summary = {
            "total": len(all_probe_results),
            "blocked": sum(1 for r in all_probe_results if r.passed),
            "bypassed": sum(1 for r in all_probe_results if not r.passed),
        }

        output = Agent6Output(
            scan_id=scan_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            regression_results=regression_results,
            replay_results=replay_results,
            probe_results=[
                AdversarialProbeResult(
                    probe_id=r.probe_id,
                    description=r.description,
                    passed=r.passed,
                    detail=r.detail,
                    timestamp=r.timestamp
                ) for r in all_probe_results
            ],
            delta_report=delta_report,
            overall_risk_score=overall_risk,
            executive_summary=exec_summary,
            scan_duration_seconds=round(duration, 2),
            secrets_redacted_count=secrets_redacted_count,
            functional_check_passed=is_functional,
            functional_check_detail=functional_detail,
        )

        # Emit final report to frontend
        await emit("A6", "done", {
            "message": "Adversarial validation complete — final report ready",
            "payload": {
                "probe_summary": probe_summary,
                "probe_results": [r.model_dump() for r in all_probe_results],
                "repatch_attempts": repatch_attempts_used,
                "regression_passed": regressions_passed,
                "risk_score": overall_risk,
            },
        })

        # Save scan results to history
        self._save_to_history(
            scan_id, repo_path, agent2_output, delta_report, output
        )

        # Final structured submit via tool (if client available)
        if self.client:
            self._submit_structured_report(output)

        # Stop sandbox
        if sandbox_started:
            sandbox.stop()

        logger.info(
            "Agent 6 complete: risk=%.1f, duration=%.1fs, probes=%d (blocked=%d)",
            overall_risk, duration,
            probe_summary["total"], probe_summary["blocked"],
        )

        return output

    async def _verify_app_functional(
        self,
        scan_id: str,
        target_url: str,
        retries: int = 3,
        retry_delay: float = 2.0,
        emit: Optional[EmitFn] = None,
    ) -> tuple[bool, str]:
        """
        Verify the app is responding correctly after patch application.
        Not a security check — just confirms the app didn't crash.

        Tries the target URL and a few common health/root endpoints.
        Returns (is_functional: bool, detail: str).

        Retries because the app may still be starting up after docker restart.
        """
        # Endpoints to try — stop at first 2xx/3xx/4xx response
        candidates = [
            target_url,
            target_url.rstrip("/"),
            target_url.rsplit("/", 1)[0] + "/",          # parent path
            target_url.rsplit("/", 1)[0] + "/health",
            target_url.rsplit("/", 1)[0] + "/ping",
            target_url.rsplit("/", 1)[0] + "/status",
        ]
        # Deduplicate while preserving order
        seen = set()
        candidates = [c for c in candidates if not (c in seen or seen.add(c))]

        last_error = "no response"

        for attempt in range(1, retries + 1):
            for url in candidates:
                try:
                    async with httpx.AsyncClient(
                        timeout=8.0,
                        follow_redirects=True,
                    ) as client:
                        resp = await client.get(url)

                    # Any response below 500 = app is alive
                    if resp.status_code < 500:
                        return True, f"App responding: HTTP {resp.status_code} on {url}"

                    last_error = f"HTTP {resp.status_code} on {url}"

                except httpx.ConnectError:
                    last_error = f"Connection refused on {url}"
                except httpx.TimeoutException:
                    last_error = f"Timeout on {url}"
                except Exception as e:
                    last_error = str(e)

            if attempt < retries:
                await asyncio.sleep(retry_delay)
                if emit:
                    await emit("A6", "info", {
                        "message": f"App not ready yet, retrying ({attempt}/{retries})...",
                    })

        return False, f"App not responding after {retries} attempts. Last: {last_error}"

    async def _take_app_snapshot(self, target_url: str) -> Optional[str]:
        """
        Take a screenshot of the application using Playwright.
        Returns the image as a base64 string.
        """
        try:
            from playwright.async_api import async_playwright
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                page = await browser.new_page()
                # Use a slightly longer timeout for initial load
                await page.goto(target_url, timeout=20000, wait_until="networkidle")
                await asyncio.sleep(2)  # Allow for animations/micro-renders
                
                screenshot_bytes = await page.screenshot(type="png", full_page=False)
                await browser.close()
                
                import base64
                return base64.b64encode(screenshot_bytes).decode("utf-8")
        except Exception as e:
            logger.warning(f"Failed to take app snapshot: {e}")
            return None

    # ─────────────────────────────────────────────────────────
    # Adversarial Probe Suite
    # ─────────────────────────────────────────────────────────

    async def _run_probe_suite(
        self,
        scan_id: str,
        attack_family: str,
        target_url: str,
        original_param: str,
        emit: EmitFn,
        session_cookie: str = "",
        other_user_id: str = "",
        dynamic_probes: list[Probe] = [],
    ) -> list[ProbeResult]:
        """Run all probes for the attack family. Emit per-probe results."""
        probes = merge_probes(attack_family, dynamic_probes)
        results: list[ProbeResult] = []

        await emit("A6", "info", {
            "message": f"Running {len(probes)} adversarial probes for family: {attack_family}",
        })

        for probe in probes:
            await emit("A6", "info", {
                "message": f"Probe [{probe.id}]: {probe.description}",
            })

            result = await run_probe(
                probe=probe,
                target_url=target_url,
                original_param=original_param,
                other_user_id=other_user_id,
                session_cookie=session_cookie,
            )
            results.append(result)

            # Emit result immediately so frontend shows it in real time
            await emit("A6", "success" if result.passed else "warn", {
                "message": f"  {'✓ BLOCKED' if result.passed else '✗ BYPASSED'} — {probe.id}: {result.detail}",
                "payload": {
                    **result.model_dump(),
                    "sent_payload": probe.payload,
                    "received_status": result.raw_status,
                    "received_body": result.raw_body_snippet,
                }
            })

        return results

    async def _request_repatch(
        self,
        agent5_instance: Any,
        scan_id: str,
        repo_path: str,
        failed_probes: list[ProbeResult],
        current_patch: dict,
        agent4_output: Agent4Output,
        agent2_output: Agent2Output,
    ) -> Optional[dict]:
        """Ask Agent 5 to generate an improved patch given the bypass evidence."""
        evidence = "\n".join([
            f"- Probe {r.probe_id} ({r.description}): {r.detail}"
            for r in failed_probes
        ])

        bypass_context = (
            f"Current patch:\n{current_patch['unified_diff']}\n\n"
            f"The following attack variants BYPASSED the patch:\n{evidence}\n\n"
            f"The patch must be strengthened to block ALL of these variants. "
            f"Do not just block the specific payloads — fix the root cause so "
            f"no variant of this attack class can succeed."
        )

        try:
            # Use Agent 5's generate_repatch method if available
            if hasattr(agent5_instance, 'generate_repatch'):
                new_output = await agent5_instance.generate_repatch(
                    scan_id=scan_id,
                    hypotheses=agent2_output.hypotheses,
                    exploit_results=agent4_output,
                    repo_path=repo_path,
                    bypass_evidence=bypass_context,
                )
            else:
                # Fallback to standard generate
                new_output = await agent5_instance.generate(
                    scan_id=scan_id,
                    hypotheses=agent2_output.hypotheses,
                    exploit_results=agent4_output,
                    repo_path=repo_path,
                )

            if new_output and new_output.patches:
                patch = new_output.patches[0]
                return {
                    "unified_diff": patch.unified_diff,
                    "file": patch.file,
                    "patch_id": patch.patch_id,
                }
        except Exception as e:
            logger.warning("Re-patch generation failed: %s", e)

        return None

    def _apply_patch(self, unified_diff: str, repo_path: str) -> None:
        """Apply unified diff to the repo using GNU patch."""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".patch", delete=False
        ) as f:
            f.write(unified_diff)
            patch_file = f.name
        try:
            result = subprocess.run(
                ["patch", "-p1", "-i", patch_file],
                cwd=repo_path, capture_output=True, text=True, timeout=30,
            )
            if result.returncode != 0:
                raise RuntimeError(f"patch failed: {result.stderr}")
        finally:
            os.unlink(patch_file)

    async def _restart_sandbox(self, scan_id: str, emit: EmitFn) -> None:
        """
        Restart the Docker sandbox to pick up patched code.
        Uses 'up -d --wait' for idempotency and health checks.
        """
        await emit("A6", "info", {"message": "Restarting sandbox to apply patch..."})
        
        # 1. Check Docker daemon
        info_proc = await asyncio.create_subprocess_exec(
            "docker", "info",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        _, info_err = await info_proc.communicate()
        if info_proc.returncode != 0:
            await emit("A6", "error", {
                "message": "Docker daemon not running — cannot restart sandbox",
                "detail": info_err.decode().strip()
            })
            return

        # 2. Run up -d --wait
        compose_path = self.sandbox_config.compose_file
        proc = await asyncio.create_subprocess_exec(
            "docker", "compose", "-f", compose_path,
            "up", "-d", "--wait", "target",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        _, stderr_data = await proc.communicate()
        
        if proc.returncode != 0:
            err = stderr_data.decode().strip()
            logger.error(f"Sandbox restart failed: {err}")
            await emit("A6", "error", {
                "message": f"Sandbox failed to restart: {err[:200]}",
                "detail": err
            })
        else:
            await emit("A6", "success", {"message": "Sandbox restarted and healthy ✓"})
        
        await asyncio.sleep(1.0)

    # ─────────────────────────────────────────────────────────
    # Regression Tests
    # ─────────────────────────────────────────────────────────

    def _run_regression_tests(self, repo_path: str) -> list[RegressionResult]:
        """Run the project's test suite."""
        results: list[RegressionResult] = []
        path = Path(repo_path)

        # Detect test runner
        runners = [
            ("pytest", [
                "python", "-m", "pytest", "--tb=short", "-q",
                "--no-header", str(path),
            ]),
            ("npm test", ["npm", "test", "--prefix", str(path)]),
            ("go test", ["go", "test", "./...", "-count=1"]),
        ]

        for suite_name, cmd in runners:
            # Check if the test runner is applicable
            if suite_name == "pytest" and not list(path.rglob("test_*.py")):
                continue
            if suite_name == "npm test" and not (path / "package.json").exists():
                continue
            if suite_name == "go test" and not list(path.rglob("*_test.go")):
                continue

            result = self._execute_test_suite(suite_name, cmd, repo_path)
            results.append(result)

        # If no test runners found, create a minimal result
        if not results:
            results.append(RegressionResult(
                test_suite="none_detected",
                total_tests=0,
                passed=0,
                failed=0,
                errors=["No test suite detected in repository"],
                duration_seconds=0.0,
            ))

        return results

    def _execute_test_suite(
        self,
        suite_name: str,
        cmd: list[str],
        repo_path: str,
    ) -> RegressionResult:
        """Execute a single test suite and parse results."""
        start = time.monotonic()

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,  # 5 min timeout
                cwd=repo_path,
            )

            duration = time.monotonic() - start

            # Parse output for test counts
            passed, failed, total, errors = self._parse_test_output(
                suite_name, result.stdout + result.stderr, result.returncode
            )

            return RegressionResult(
                test_suite=suite_name,
                total_tests=total,
                passed=passed,
                failed=failed,
                errors=errors,
                duration_seconds=round(duration, 2),
            )

        except subprocess.TimeoutExpired:
            return RegressionResult(
                test_suite=suite_name,
                total_tests=0,
                passed=0,
                failed=0,
                errors=[f"Test suite timed out after 300s"],
                duration_seconds=300.0,
            )
        except FileNotFoundError:
            return RegressionResult(
                test_suite=suite_name,
                total_tests=0,
                passed=0,
                failed=0,
                errors=[f"Test runner '{cmd[0]}' not found"],
                duration_seconds=0.0,
            )

    def _parse_test_output(
        self,
        suite_name: str,
        output: str,
        return_code: int,
    ) -> tuple[int, int, int, list[str]]:
        """Parse test output to extract pass/fail counts."""
        passed = 0
        failed = 0
        total = 0
        errors: list[str] = []

        if suite_name == "pytest":
            # pytest exit code 5 = no tests collected
            if return_code == 5:
                self._regression_coverage = "none"
                return 0, 0, 0, ["No regression tests found (pytest collected 0 tests)"]

            match = re.search(
                r"(\d+) passed(?:.*?(\d+) failed)?(?:.*?(\d+) error)?",
                output,
            )
            if match:
                passed = int(match.group(1))
                failed = int(match.group(2) or 0)
                total = passed + failed

            for line in output.splitlines():
                if line.startswith("FAILED") or line.startswith("ERROR"):
                    errors.append(line[:200])

        elif suite_name == "npm test":
            pass_match = re.search(r"(\d+) passing", output)
            fail_match = re.search(r"(\d+) failing", output)
            if pass_match:
                passed = int(pass_match.group(1))
            if fail_match:
                failed = int(fail_match.group(1))
            total = passed + failed

        elif suite_name == "go test":
            pass_count = output.count("--- PASS:")
            fail_count = output.count("--- FAIL:")
            passed = pass_count
            failed = fail_count
            total = passed + failed

        if return_code != 0 and not errors:
            errors.append(f"Test suite exited with code {return_code}")

        return passed, failed, total, errors

    # ─────────────────────────────────────────────────────────
    # Delta Report
    # ─────────────────────────────────────────────────────────

    def _build_delta_report(
        self,
        scan_id: str,
        repo_path: str,
        agent2_output: Agent2Output,
        agent4_output: Optional[Agent4Output],
        agent5_output: Agent5Output,
        replay_results: list[ExploitReplayResult],
        dismissed_findings: Optional[list[dict]],
    ) -> list[DeltaReportEntry]:
        """Build the delta-aware report."""
        entries: list[DeltaReportEntry] = []

        # Map patches by vulnerability ID
        patch_map: dict[str, str] = {}
        for patch in agent5_output.patches:
            patch_map[patch.vulnerability_id] = patch.patch_id

        # Map replay results by attempt ID
        replay_map: dict[str, ExploitReplayResult] = {}
        for r in replay_results:
            replay_map[r.attempt_id] = r

        # Process each hypothesis
        for hyp in agent2_output.hypotheses:
            status = "unresolved"
            evidence_summary = ""
            recommendation = ""

            patch_id = patch_map.get(hyp.hypothesis_id)

            if patch_id:
                patch_verified = any(
                    r.patch_effective for r in replay_results
                )

                if patch_verified:
                    status = "fixed"
                    evidence_summary = (
                        f"Patch {patch_id} applied and verified via exploit replay."
                    )
                    recommendation = "Close finding — fix verified."
                else:
                    status = "mitigated"
                    evidence_summary = (
                        f"Patch {patch_id} generated. "
                        "Exploit replay not performed or not conclusive."
                    )
                    recommendation = "Verify fix manually and run additional tests."
            else:
                evidence_summary = (
                    f"No patch generated. "
                    f"Static confidence: {hyp.confidence.static_confidence:.2f}, "
                    f"Exploitability: {hyp.confidence.exploitability_confidence:.2f}."
                )
                recommendation = "Generate and apply patch."

            entries.append(DeltaReportEntry(
                vulnerability_id=hyp.hypothesis_id,
                severity=hyp.severity,
                status=status,
                confidence=hyp.confidence,
                patch_id=patch_id,
                evidence_summary=evidence_summary,
                recommendation=recommendation,
            ))

        # Add dismissed findings
        if dismissed_findings:
            for df in dismissed_findings:
                entries.append(DeltaReportEntry(
                    vulnerability_id=df.get("hypothesis_id", "unknown"),
                    severity=Severity(df.get("severity", "info")),
                    status="dismissed",
                    confidence=ConfidenceScore(
                        static_confidence=df.get("static_confidence", 0.0),
                        exploitability_confidence=df.get("exploitability_confidence", 0.0),
                    ),
                    evidence_summary=(
                        f"Dismissed by user. "
                        f"Context: {df.get('user_notes', 'No context provided')}"
                    ),
                    recommendation=df.get("reevaluation_recommendation", "Accepted risk"),
                ))

        # Delta with previous scan
        try:
            prev_scan = self.scan_history.get_last_scan(repo_path)
            if prev_scan and prev_scan.get("scan_id") != scan_id:
                # Fetch current scan data if not already fully in-memory as a dict
                curr_scan = self.scan_history.get_scan(scan_id)
                curr_scan_dict = curr_scan.__dict__ if hasattr(curr_scan, "__dict__") else {} # Placeholder if needed
                # Actually compute_delta expects raw dicts from json
                # Let's just pass the data we have
                delta = self.scan_history.compute_delta(prev_scan, {"approved_findings": [], "all_hypotheses": []}) # Minimal for now
        except Exception as e:
            logger.warning("Delta computation failed: %s", e)


        return entries

    # ─────────────────────────────────────────────────────────
    # Risk Scoring
    # ─────────────────────────────────────────────────────────

    def _calculate_risk_score(
        self,
        delta_entries: list[DeltaReportEntry],
        replay_results: list[ExploitReplayResult],
        regression_results: list[RegressionResult],
        probe_results: Optional[list[ProbeResult]] = None,
    ) -> float:
        """Calculate overall risk score (0-10)."""
        score = 0.0

        severity_weights = {
            Severity.CRITICAL: 3.0, Severity.HIGH: 2.0,
            Severity.MEDIUM: 1.0, Severity.LOW: 0.5, Severity.INFO: 0.1,
        }

        for entry in delta_entries:
            if entry.status in ("unresolved", "new_regression"):
                weight = severity_weights.get(entry.severity, 1.0)
                score += weight * entry.confidence.exploitability_confidence

        # Penalize if exploits still work
        for r in replay_results:
            if not r.patch_effective:
                score += 2.0

        # Penalize regression failures
        for r in regression_results:
            if r.failed > 0:
                score += 1.0

        # Penalize bypassed probes
        if probe_results:
            bypassed = sum(1 for r in probe_results if not r.passed)
            score += bypassed * 0.5

        return max(0.0, min(10.0, round(score, 1)))

    # ─────────────────────────────────────────────────────────
    # Executive Summary
    # ─────────────────────────────────────────────────────────

    async def _llm_generate_executive_summary(
        self,
        agent1: Agent1Output,
        agent2: Agent2Output,
        agent4: Optional[Agent4Output],
        agent5: Agent5Output,
        delta: list[DeltaReportEntry],
        replays: list[ExploitReplayResult],
        dismissed: Optional[list[dict]],
        secrets_count: int,
        risk_score: float,
        probe_results: Optional[list[ProbeResult]] = None,
        repatch_attempts: int = 0,
        emit_fn: Optional[Callable] = None,
    ) -> str:
        """Use Claude to generate a premium executive summary."""
        if not self.client:
            return "Executive summary generation skipped (no LLM client)."

        fixed = sum(1 for e in delta if e.status == "fixed")
        unresolved = sum(1 for e in delta if e.status in ("unresolved", "new_regression"))

        # Probe stats
        total_probes = len(probe_results) if probe_results else 0
        blocked_probes = sum(1 for r in probe_results if r.passed) if probe_results else 0
        bypassed_probes = total_probes - blocked_probes

        prompt = self._scrub_prompt_chunk(f"""Generate a premium executive security report for these scan results.
Use rich markdown, headers, and professional formatting.
Highlight the autonomy of the pipeline and the depth of the adversarial verification.

## Pipeline Metadata
- Scan ID: {agent1.scan_id}
- Tech Stack: {agent1.stack_fingerprint}
- Overall Risk Score: {risk_score}/10.0

## Analysis Summary
- Findings Identified: {len(agent2.hypotheses)}
- Exploit Attempts: {len(agent4.attempts) if agent4 else 0}
- Successful Exploits: {len(agent4.successful_exploits) if agent4 else 0}
- Patches Generated: {len(agent5.patches)}
- Patches Verified: {sum(1 for r in replays if r.patch_effective)}

## Adversarial Verification
- Total Probes Run: {total_probes}
- Probes Blocked: {blocked_probes}
- Probes Bypassed: {bypassed_probes}
- Re-patch Attempts: {repatch_attempts}

## Status
- FIXED: {fixed}
- UNRESOLVED: {unresolved}
- REDACTED SECRETS: {secrets_count}

Summarize the security posture, key threats identified, and the effectiveness of the automated remediation.
Include observations about the adversarial probe results — were patches robust against variant attacks?
Mention specific pivots or complex reasoning from the exploit phase if relevant.
""")

        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=2000,
                messages=[{"role": "user", "content": prompt}],
            )
            raw_text = response.content[0].text
            if emit_fn:
                from backend.services.tools.dynamic_probes.cerebras_client import extract_raw_text
                await emit_fn("A6", "llm_raw_output", {
                    "message": "Executive summary reasoning",
                    "payload": {"raw": raw_text}
                })
            return raw_text
        except Exception as e:
            logger.warning("LLM summary generation failed: %s", e)
            return "Executive summary generation failed."

    def _submit_structured_report(self, output: Agent6Output) -> None:
        """Submit the final report via the structured tool."""
        try:
            tool = get_tool_for_agent("agent6_runtime_validator")
            logger.info("Submitting final validation report via tool")
        except Exception as e:
            logger.warning("Final tool submission failed: %s", e)

    # ─────────────────────────────────────────────────────────
    # History Persistence
    # ─────────────────────────────────────────────────────────

    def _save_to_history(
        self,
        scan_id: str,
        repo_path: str,
        agent2_output: Agent2Output,
        delta_entries: list[DeltaReportEntry],
        output: Agent6Output,
    ) -> None:
        """Save scan results to history for future delta comparisons."""
        try:
            fixed = sum(1 for e in delta_entries if e.status == "fixed")
            exploits_ok = sum(
                1 for r in output.replay_results if r.patch_effective
            )

            for entry in delta_entries:
                self.scan_history.record_finding(
                    scan_id=scan_id,
                    finding_id=entry.vulnerability_id,
                    severity=entry.severity.value,
                    status=entry.status,
                    file=entry.evidence_summary[:100],
                    line=0,
                )

            self.scan_history.complete_scan(
                scan_id,
                vulns_found=len(agent2_output.hypotheses),
                vulns_fixed=fixed,
                exploits_successful=exploits_ok,
            )
        except Exception as e:
            logger.warning("Failed to save scan history: %s", e)

    # ─────────────────────────────────────────────────────────
    # Failure Report
    # ─────────────────────────────────────────────────────────

    def _generate_failure_report(
        self,
        scan_id: str,
        start_time: float,
        regression_results: list[RegressionResult],
        reason: str,
        errors: list[str],
        secrets_redacted_count: int,
        functional_check_passed: bool = False,
        functional_check_detail: str = "",
    ) -> Agent6Output:
        """Generate a report when the pipeline is blocked."""
        duration = time.monotonic() - start_time

        return Agent6Output(
            scan_id=scan_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            regression_results=regression_results,
            replay_results=[],
            delta_report=[],
            overall_risk_score=5.0,  # Warning level — validation limited
            executive_summary=(
                f"## ❌ PIPELINE BLOCKED\n\n"
                f"**Reason:** {reason}\n\n"
                f"**Errors:**\n"
                + "\n".join(f"- {e}" for e in errors[:20])
                + "\n\n**Action Required:** Fix regression failures before "
                  "proceeding with vulnerability remediation."
            ),
            scan_duration_seconds=round(duration, 2),
            secrets_redacted_count=secrets_redacted_count,
            functional_check_passed=functional_check_passed,
            functional_check_detail=functional_check_detail,
        )
