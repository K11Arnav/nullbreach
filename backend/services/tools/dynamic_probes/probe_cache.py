# backend/tools/dynamic_probes/probe_cache.py

import json, time, hashlib, os
from pathlib import Path
from backend.services.tools.probe_library import Probe

CACHE_DIR = Path(os.environ.get("NULLBREACH_CACHE_DIR", "/tmp/nullbreach_cache"))
CACHE_TTL_SECONDS = 12 * 60 * 60   # 12 hours

class ProbeCache:
    def __init__(self):
        CACHE_DIR.mkdir(parents=True, exist_ok=True)

    def _key(self, stack_fingerprint: str) -> Path:
        h = hashlib.sha256(stack_fingerprint.encode()).hexdigest()[:16]
        return CACHE_DIR / f"probes_{h}.json"

    def get(self, stack_fingerprint: str) -> list[Probe] | None:
        path = self._key(stack_fingerprint)
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text())
            if time.time() - data["cached_at"] > CACHE_TTL_SECONDS:
                path.unlink()
                return None
            return [Probe(**p) for p in data["probes"]]
        except Exception:
            return None

    def set(self, stack_fingerprint: str, probes: list[Probe]):
        path = self._key(stack_fingerprint)
        path.write_text(json.dumps({
            "cached_at": time.time(),
            "stack_fingerprint": stack_fingerprint,
            "probes": [p.model_dump() for p in probes],
        }, indent=2))

    def invalidate(self, stack_fingerprint: str):
        self._key(stack_fingerprint).unlink(missing_ok=True)


probe_cache = ProbeCache()
