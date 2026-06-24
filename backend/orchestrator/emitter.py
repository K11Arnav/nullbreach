"""
orchestrator/emitter.py — Global SSE Emitter Registry

Used to avoid serializing functions in LangGraph state.
"""
from typing import Any, Callable, Dict, Optional

EmitFn = Callable[[str, str, dict], Any]

class EmitterRegistry:
    _emitters: Dict[str, EmitFn] = {}

    @classmethod
    def register(cls, scan_id: str, emit_fn: EmitFn):
        """Register an emitter for a scan session."""
        cls._emitters[scan_id] = emit_fn

    @classmethod
    def get(cls, scan_id: str) -> Optional[EmitFn]:
        """Retrieve the emitter for a scan session."""
        return cls._emitters.get(scan_id)

    @classmethod
    def unregister(cls, scan_id: str):
        """Clean up emitter after scan completion."""
        cls._emitters.pop(scan_id, None)
