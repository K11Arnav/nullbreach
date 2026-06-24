# backend/tools/dynamic_probes/merger.py

from backend.services.tools.probe_library import Probe, get_probes_for_family


def merge_probes(
    family: str,
    dynamic_probes: list[Probe],
) -> list[Probe]:
    """
    Merge static probes for a family with dynamic CVE-derived probes.
    Deduplicates by payload similarity.
    Dynamic probes are appended after static ones — static probes always run first.
    """
    static = get_probes_for_family(family)
    dynamic_for_family = [p for p in dynamic_probes if p.family == family]

    # Deduplicate: skip dynamic probes whose payload is already covered by static ones
    static_payloads = {_normalize_payload(p.payload) for p in static}
    unique_dynamic = [
        p for p in dynamic_for_family
        if _normalize_payload(p.payload) not in static_payloads
    ]

    return static + unique_dynamic


def _normalize_payload(payload: str) -> str:
    """Normalize for dedup comparison — lowercase, strip whitespace, decode URL encoding."""
    import urllib.parse
    return urllib.parse.unquote(payload.lower().strip())


def get_all_families_from_dynamic(dynamic_probes: list[Probe]) -> set[str]:
    """Returns the set of vuln families present in dynamic probes."""
    return {p.family for p in dynamic_probes}
