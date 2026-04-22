"""
graph/checkpoint.py — Checkpoint persistence for --resume

Saves pipeline state to disk after each agent completes.
Only serializable Pydantic models + primitives are checkpointed.
"""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

CHECKPOINT_DIR = Path(".nullbreach-checkpoints")


class CheckpointManager:
    """Persists pipeline state to disk between agent nodes."""

    def __init__(self, scan_id: str, base_dir: Optional[Path] = None):
        self.scan_id = scan_id
        self.base_dir = (base_dir or CHECKPOINT_DIR) / scan_id
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def save(self, node_name: str, state: dict[str, Any]) -> Path:
        """
        Save checkpoint after a node completes.

        Only serializes keys that are JSON-safe or Pydantic models.
        Non-serializable values are stored as type annotations.
        """
        checkpoint = {
            "scan_id": self.scan_id,
            "node_name": node_name,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "state": {},
        }

        for key, value in state.items():
            try:
                if value is None:
                    checkpoint["state"][key] = None
                elif hasattr(value, "model_dump"):
                    # Pydantic model
                    checkpoint["state"][key] = {
                        "__pydantic__": type(value).__name__,
                        "data": value.model_dump(mode="json"),
                    }
                elif isinstance(value, (str, int, float, bool)):
                    checkpoint["state"][key] = value
                elif isinstance(value, list):
                    serialized = []
                    for item in value:
                        if hasattr(item, "model_dump"):
                            serialized.append({
                                "__pydantic__": type(item).__name__,
                                "data": item.model_dump(mode="json"),
                            })
                        else:
                            serialized.append(item)
                    checkpoint["state"][key] = serialized
                elif isinstance(value, dict):
                    checkpoint["state"][key] = value
                else:
                    checkpoint["state"][key] = {"__type__": type(value).__name__}
            except Exception as e:
                logger.debug("Cannot serialize key %s: %s", key, e)
                checkpoint["state"][key] = {
                    "__type__": type(value).__name__,
                    "__error__": str(e),
                }

        # Write numbered checkpoint
        existing = sorted(self.base_dir.glob("checkpoint_*.json"))
        index = len(existing)
        path = self.base_dir / f"checkpoint_{index:03d}_{node_name}.json"

        path.write_text(json.dumps(checkpoint, indent=2, default=str))
        logger.info("Checkpoint saved: %s", path.name)

        # Also write a "latest" pointer
        latest = self.base_dir / "latest.json"
        latest.write_text(json.dumps({
            "index": index,
            "node": node_name,
            "path": path.name,
            "timestamp": checkpoint["timestamp"],
        }, indent=2))

        return path

    def load_latest(self) -> Optional[dict[str, Any]]:
        """Load the most recent checkpoint."""
        latest_ptr = self.base_dir / "latest.json"
        if not latest_ptr.exists():
            return None

        try:
            ptr = json.loads(latest_ptr.read_text())
            cp_path = self.base_dir / ptr["path"]
            if not cp_path.exists():
                return None

            cp = json.loads(cp_path.read_text())
            return cp
        except (json.JSONDecodeError, KeyError) as e:
            logger.warning("Failed to load checkpoint: %s", e)
            return None

    def get_resume_node(self) -> Optional[str]:
        """Get the node to resume from (the one AFTER the last completed)."""
        cp = self.load_latest()
        if not cp:
            return None

        node_order = [
            "preflight", "agent1", "agent2", "triage_gate",
            "agent3", "agent4", "agent5", "agent6",
        ]

        completed_node = cp.get("node_name", "")
        if completed_node in node_order:
            idx = node_order.index(completed_node)
            if idx + 1 < len(node_order):
                return node_order[idx + 1]

        return None

    def restore_state(self) -> dict[str, Any]:
        """
        Restore raw state dict from the latest checkpoint.

        NOTE: Pydantic models are returned as raw dicts with __pydantic__
        markers. The caller must deserialize them using the appropriate
        model classes.
        """
        cp = self.load_latest()
        if not cp:
            return {}

        raw_state = cp.get("state", {})

        # Flatten: extract pydantic data back to raw form for pipeline
        restored: dict[str, Any] = {}
        for key, value in raw_state.items():
            if isinstance(value, dict) and "__pydantic__" in value:
                restored[key] = value.get("data")
            elif isinstance(value, list):
                items = []
                for item in value:
                    if isinstance(item, dict) and "__pydantic__" in item:
                        items.append(item.get("data"))
                    else:
                        items.append(item)
                restored[key] = items
            else:
                restored[key] = value

        return restored

    def list_checkpoints(self) -> list[dict[str, str]]:
        """List all checkpoints for this scan."""
        results: list[dict[str, str]] = []
        for cp_file in sorted(self.base_dir.glob("checkpoint_*.json")):
            try:
                cp = json.loads(cp_file.read_text())
                results.append({
                    "file": cp_file.name,
                    "node": cp.get("node_name", "?"),
                    "timestamp": cp.get("timestamp", "?"),
                })
            except Exception:
                continue
        return results
