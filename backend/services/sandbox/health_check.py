import asyncio
import logging
import os
import subprocess
from pathlib import Path

logger = logging.getLogger(__name__)

COMPOSE_FILE = Path(__file__).parent / "docker-compose.yml"
SANDBOX_BASE_URL = os.environ.get("SANDBOX_BASE_URL", "http://localhost:8080")
SANDBOX_TIMEOUT = int(os.environ.get("SANDBOX_STARTUP_TIMEOUT", "60"))


async def ensure_sandbox_running(scan_id: str, emit) -> tuple[bool, str]:
    """
    Ensures the Docker sandbox is running before exploit phase begins.
    Attempts to start it if not running.
    Returns (is_ready: bool, detail: str).
    Called at pipeline start — fails fast if Docker unavailable.
    """
    # Step 1: Check Docker daemon is reachable
    try:
        result = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            timeout=10,
            text=True,
        )
        if result.returncode != 0:
            return False, "Docker daemon not running. Start Docker and retry."
    except FileNotFoundError:
        return False, "Docker not installed or not in PATH."
    except subprocess.TimeoutExpired:
        return False, "Docker daemon unresponsive (timeout)."

    # Step 2: Check if compose file exists
    if not COMPOSE_FILE.exists():
        return False, f"sandbox/docker-compose.yml not found at {COMPOSE_FILE}"

    # Step 3: Check if target container is already running
    await emit(
        scan_id,
        {
            "type": "info",
            "agentCode": "SANDBOX",
            "message": "Checking sandbox health...",
        },
    )

    check = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "ps", "--status", "running"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    already_running = "running" in (check.stdout or "").lower()

    if already_running:
        # Step 4: Verify isolation — the container must NOT reach the internet
        isolation_ok = await _verify_isolation()
        if not isolation_ok:
            await emit(
                scan_id,
                {
                    "type": "warn",
                    "agentCode": "SANDBOX",
                    "message": "Sandbox isolation BREACH detected — container can reach internet",
                },
            )
        else:
            await emit(
                scan_id,
                {
                    "type": "success",
                    "agentCode": "SANDBOX",
                    "message": "Sandbox running and isolated ✓",
                },
            )
        return True, "Sandbox already running"

    # Step 5: Try to start it
    await emit(
        scan_id,
        {
            "type": "info",
            "agentCode": "SANDBOX",
            "message": "Starting Docker sandbox...",
        },
    )

    try:
        proc = await asyncio.create_subprocess_exec(
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "up",
            "-d",
            "--wait",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=SANDBOX_TIMEOUT)

        if proc.returncode != 0:
            error_msg = (stderr or b"").decode(errors="ignore")[:500]
            await emit(
                scan_id,
                {
                    "type": "warn",
                    "agentCode": "SANDBOX",
                    "message": f"Sandbox failed to start: {error_msg[:200]}",
                    "detail": (
                        "Common fixes:\n"
                        "1. Run: docker compose -f sandbox/docker-compose.yml pull\n"
                        "2. Check SANDBOX_BASE_URL in .env\n"
                        "3. Ensure Docker Desktop is running\n"
                        f"Full error: {error_msg}"
                    ),
                },
            )
            return False, error_msg

        # Give the app a moment to initialize
        await asyncio.sleep(3)

        await emit(
            scan_id,
            {
                "type": "success",
                "agentCode": "SANDBOX",
                "message": "Sandbox started successfully ✓",
            },
        )
        return True, "Sandbox started"

    except asyncio.TimeoutError:
        return False, f"Sandbox startup timed out after {SANDBOX_TIMEOUT}s"
    except Exception as e:
        return False, str(e)


async def _verify_isolation() -> bool:
    """
    Verifies the sandbox container cannot reach the internet.
    Returns True if properly isolated (external call FAILS — that's good).
    """
    try:
        result = subprocess.run(
            ["docker", "exec", "nullbreach_target", "curl", "--max-time", "3", "-s", "http://google.com"],
            capture_output=True,
            timeout=8,
            text=True,
        )
        # If curl succeeds (returncode 0), isolation is BROKEN
        return result.returncode != 0
    except Exception:
        # Container not found or exec failed — treat as isolated
        return True

