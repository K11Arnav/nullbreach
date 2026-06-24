"""
tests/test_pipeline.py — Phase 3 Pipeline Tests

Tests for:
  - Checkpoint save/load/resume
  - Smart loop exit logic (should_loop)
  - CLI argument handling
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest


# ─────────────────────────────────────────────────────────────
# Test Checkpoint Manager
# ─────────────────────────────────────────────────────────────

class TestCheckpointManager:
    """Test checkpoint save/load/resume cycle."""

    def test_save_and_load(self, tmp_path):
        from graph.checkpoint import CheckpointManager

        cm = CheckpointManager("scan-001", base_dir=tmp_path)

        state = {
            "scan_id": "scan-001",
            "repo_path": "/tmp/test-repo",
            "current_loop": 2,
            "completed": False,
            "errors": [],
        }

        path = cm.save("agent2", state)
        assert path.exists()

        loaded = cm.load_latest()
        assert loaded is not None
        assert loaded["node_name"] == "agent2"
        assert loaded["state"]["scan_id"] == "scan-001"
        assert loaded["state"]["current_loop"] == 2

    def test_resume_node_detection(self, tmp_path):
        from graph.checkpoint import CheckpointManager

        cm = CheckpointManager("scan-002", base_dir=tmp_path)

        # Save checkpoint after agent2
        cm.save("agent2", {"scan_id": "scan-002"})
        assert cm.get_resume_node() == "triage_gate"

        # Save checkpoint after agent4
        cm.save("agent4", {"scan_id": "scan-002"})
        assert cm.get_resume_node() == "agent5"

        # Save checkpoint after agent6 (last node)
        cm.save("agent6", {"scan_id": "scan-002"})
        assert cm.get_resume_node() is None  # Nothing to resume

    def test_checkpoint_numbering(self, tmp_path):
        from graph.checkpoint import CheckpointManager

        cm = CheckpointManager("scan-003", base_dir=tmp_path)

        cm.save("preflight", {"scan_id": "scan-003"})
        cm.save("agent1", {"scan_id": "scan-003"})
        cm.save("agent2", {"scan_id": "scan-003"})

        cps = cm.list_checkpoints()
        assert len(cps) == 3
        assert cps[0]["node"] == "preflight"
        assert cps[1]["node"] == "agent1"
        assert cps[2]["node"] == "agent2"

    def test_pydantic_model_serialization(self, tmp_path):
        from graph.checkpoint import CheckpointManager
        from backend.models.agent_outputs import ConfidenceScore

        cm = CheckpointManager("scan-004", base_dir=tmp_path)

        cs = ConfidenceScore(
            static_confidence=0.9,
            exploitability_confidence=0.7,
        )

        state = {
            "scan_id": "scan-004",
            "confidence": cs,
        }

        cm.save("agent1", state)
        restored = cm.restore_state()

        assert restored["scan_id"] == "scan-004"
        # Pydantic model should be restored as raw dict
        assert restored["confidence"]["static_confidence"] == 0.9

    def test_list_serialization(self, tmp_path):
        from graph.checkpoint import CheckpointManager

        cm = CheckpointManager("scan-005", base_dir=tmp_path)

        state = {
            "scan_id": "scan-005",
            "errors": ["error1", "error2"],
            "dismissed_findings": [
                {"hypothesis_id": "h-001", "severity": "high"},
            ],
        }

        cm.save("triage_gate", state)
        restored = cm.restore_state()

        assert len(restored["errors"]) == 2
        assert restored["dismissed_findings"][0]["hypothesis_id"] == "h-001"


# ─────────────────────────────────────────────────────────────
# Test Smart Loop Exit
# ─────────────────────────────────────────────────────────────

class TestSmartLoopExit:
    """Test should_loop conditional edge logic."""

    def _make_state(self, **overrides):
        from graph.pipeline import PipelineState

        base = PipelineState(
            scan_id="test",
            repo_path="/tmp",
            max_loops=5,
            current_loop=0,
            should_retry=False,
            best_strategy_score=1.0,
            loop_exit_reason=None,
        )
        base.update(overrides)
        return base

    def test_success_proceeds_to_patch(self):
        from graph.pipeline import should_loop
        from backend.models.agent_outputs import Agent4Output

        agent4 = MagicMock(spec=Agent4Output)
        agent4.successful_exploits = ["exploit-001"]

        state = self._make_state(agent4_output=agent4, should_retry=True)
        assert should_loop(state) == "agent5"
        assert state["loop_exit_reason"] == "exploit_success"

    def test_max_loops_exits(self):
        from graph.pipeline import should_loop
        from backend.models.agent_outputs import Agent4Output

        agent4 = MagicMock(spec=Agent4Output)
        agent4.successful_exploits = []

        state = self._make_state(
            agent4_output=agent4,
            current_loop=5, max_loops=5,
            should_retry=True,
        )
        assert should_loop(state) == "agent5"
        assert "max_loops_reached" in state["loop_exit_reason"]

    def test_low_score_exits_early(self):
        from graph.pipeline import should_loop, STRATEGY_EXIT_THRESHOLD
        from backend.models.agent_outputs import Agent4Output

        agent4 = MagicMock(spec=Agent4Output)
        agent4.successful_exploits = []

        state = self._make_state(
            agent4_output=agent4,
            current_loop=1, max_loops=5,
            should_retry=True,
            best_strategy_score=0.1,  # Below 0.25 threshold
        )
        assert should_loop(state) == "agent5"
        assert "strategy_exhausted" in state["loop_exit_reason"]

    def test_retry_loops_back(self):
        from graph.pipeline import should_loop
        from backend.models.agent_outputs import Agent4Output

        agent4 = MagicMock(spec=Agent4Output)
        agent4.successful_exploits = []

        state = self._make_state(
            agent4_output=agent4,
            current_loop=1, max_loops=5,
            should_retry=True,
            best_strategy_score=0.6,  # Above threshold
        )
        assert should_loop(state) == "agent3"
        assert state["current_loop"] == 2  # Incremented

    def test_no_retry_proceeds(self):
        from graph.pipeline import should_loop
        from backend.models.agent_outputs import Agent4Output

        agent4 = MagicMock(spec=Agent4Output)
        agent4.successful_exploits = []

        state = self._make_state(
            agent4_output=agent4,
            should_retry=False,
            best_strategy_score=0.8,
        )
        assert should_loop(state) == "agent5"
        assert state["loop_exit_reason"] == "agent4_no_retry"

    def test_threshold_boundary(self):
        """Score exactly at threshold should still loop."""
        from graph.pipeline import should_loop, STRATEGY_EXIT_THRESHOLD
        from backend.models.agent_outputs import Agent4Output

        agent4 = MagicMock(spec=Agent4Output)
        agent4.successful_exploits = []

        # Exactly at threshold — should still exit (< not <=)
        state = self._make_state(
            agent4_output=agent4,
            should_retry=True,
            best_strategy_score=STRATEGY_EXIT_THRESHOLD,
        )
        # 0.25 >= 0.25, so it should NOT exit early, it should loop
        assert should_loop(state) == "agent3"

    def test_score_just_below_threshold_exits(self):
        """Score just below threshold exits early."""
        from graph.pipeline import should_loop, STRATEGY_EXIT_THRESHOLD
        from backend.models.agent_outputs import Agent4Output

        agent4 = MagicMock(spec=Agent4Output)
        agent4.successful_exploits = []

        state = self._make_state(
            agent4_output=agent4,
            should_retry=True,
            best_strategy_score=STRATEGY_EXIT_THRESHOLD - 0.01,
        )
        assert should_loop(state) == "agent5"
        assert "strategy_exhausted" in state["loop_exit_reason"]


# ─────────────────────────────────────────────────────────────
# Test Pipeline State
# ─────────────────────────────────────────────────────────────

class TestPipelineState:
    """Test state creation and field defaults."""

    def test_create_initial_state(self):
        from graph.pipeline import create_initial_state

        state = create_initial_state(
            scan_id="test-001",
            repo_path="/tmp/repo",
            max_loops=3,
        )

        assert state["scan_id"] == "test-001"
        assert state["max_loops"] == 3
        assert state["current_loop"] == 0
        assert state["best_strategy_score"] == 1.0
        assert state["completed"] is False
        assert state["checkpoint_enabled"] is True

    def test_create_state_with_delta(self):
        from graph.pipeline import create_initial_state

        state = create_initial_state(
            scan_id="test-002",
            repo_path="/tmp/repo",
            delta_baseline_scan_id="prev-scan-001",
        )

        assert state["delta_baseline_scan_id"] == "prev-scan-001"

    def test_create_state_no_auto_approve(self):
        """Verify auto_approve is not in the state (removed by design)."""
        from graph.pipeline import create_initial_state

        state = create_initial_state(
            scan_id="test-003",
            repo_path="/tmp/repo",
        )

        # auto_approve should NOT be a state field anymore
        assert "auto_approve" not in state


# ─────────────────────────────────────────────────────────────
# Test CLI Arguments
# ─────────────────────────────────────────────────────────────

class TestCLIArgs:
    """Test CLI command parsing."""

    def test_version(self):
        from click.testing import CliRunner
        from cli.main import cli

        runner = CliRunner()
        result = runner.invoke(cli, ["--version"])
        assert "0.2.0" in result.output

    def test_scan_help(self):
        from click.testing import CliRunner
        from cli.main import cli

        runner = CliRunner()
        result = runner.invoke(cli, ["scan", "--help"])

        assert "--max-loops" in result.output
        assert "--resume" in result.output
        assert "--delta" in result.output
        assert "--sandbox-check" in result.output
        # These should NOT appear:
        assert "--auto-approve-low-risk" not in result.output
        assert "--auto-approve" not in result.output

    def test_audit_help(self):
        from click.testing import CliRunner
        from cli.main import cli

        runner = CliRunner()
        result = runner.invoke(cli, ["audit", "--help"])
        assert "--limit" in result.output

    def test_history_help(self):
        from click.testing import CliRunner
        from cli.main import cli

        runner = CliRunner()
        result = runner.invoke(cli, ["history", "--help"])
        assert "--repo" in result.output

    def test_report_help(self):
        from click.testing import CliRunner
        from cli.main import cli

        runner = CliRunner()
        result = runner.invoke(cli, ["report", "--help"])
        assert "SCAN_ID" in result.output
