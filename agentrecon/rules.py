"""Rule metadata registry for AgentRecon.

Each rule module owns its own ``RULES`` mapping keyed by rule code. Every entry
has the keys: ``code``, ``title``, ``severity``, ``category``, ``description``
and ``recommendation``. AR000 is produced by the config loader when a file is
not valid JSON, so its metadata lives here.
"""

from __future__ import annotations

from typing import Any

from . import config_rules, description_scan, probe, secret_scan

# Order matters only for stable presentation; consumers sort by code.
_MODULE_RULES = (
    secret_scan.RULES,
    config_rules.RULES,
    description_scan.RULES,
    probe.RULES,
)

_EXTRA_RULES: dict[str, dict[str, str]] = {
    "AR000": {
        "code": "AR000",
        "title": "Config file could not be parsed",
        "severity": "low",
        "category": "config",
        "description": (
            "A configuration file was not valid JSON (or its root was not an "
            "object), so AgentRecon could not inspect the MCP servers it declares."
        ),
        "recommendation": (
            "Fix the JSON syntax with a JSON linter, then re-run AgentRecon so "
            "the servers in that file are actually scanned."
        ),
    },
}


def _collect() -> dict[str, dict[str, str]]:
    merged: dict[str, dict[str, str]] = {}
    for mapping in _MODULE_RULES:
        for code, meta in mapping.items():
            if code in merged:
                raise ValueError(f"duplicate rule metadata for {code}")
            merged[code] = dict(meta)
    for code, meta in _EXTRA_RULES.items():
        merged.setdefault(code, dict(meta))
    return merged


RULES: dict[str, dict[str, str]] = _collect()


def all_rules() -> list[dict[str, str]]:
    """Return every known rule sorted by code, as plain copies."""
    return [dict(RULES[code]) for code in sorted(RULES)]


def rule_metadata(code: str) -> dict[str, Any]:
    """Return metadata for one rule code (empty dict when unknown)."""
    meta = RULES.get(code)
    return dict(meta) if meta else {}
