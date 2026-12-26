"""Discovery and loading of MCP / agent configuration files.

Public API (see SPEC.md section 1):
    discover_config_files(paths=None, *, include_global=True) -> list[Path]
    load_config_file(path) -> tuple[list[ServerSpec], list[Finding]]
    load_servers(paths=None, *, include_global=True) -> tuple[list[ServerSpec], list[str], list[Finding]]

Rules owned/documented here:
    AR000 - Config file could not be parsed (low, category "config", title
            "Config file could not be parsed").  Emitted for invalid JSON,
            unreadable files and JSON roots that are not objects.

This module intentionally depends only on the Python standard library.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Sequence

from .models import Finding, ServerSpec

RULES: dict[str, dict[str, str]] = {}


# Project-level config files looked for inside every directory passed to
# discover_config_files(), in this exact order.
_PROJECT_CONFIGS: tuple[str, ...] = (
    ".mcp.json",
    "mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
    "claude_desktop_config.json",
    "cline_mcp_settings.json",
    "mcp_config.json",
    ".windsurf/mcp.json",
    ".gemini/settings.json",
)

# Recognised explicit transport spellings and their normalised value.
_TRANSPORT_MAP: dict[str, str] = {
    "stdio": "stdio",
    "http": "http",
    "sse": "sse",
    "streamable-http": "http",
    "streamableHttp": "http",
}

_AUTO_APPROVE_KEYS: tuple[str, ...] = (
    "autoApprove",
    "auto_approve",
    "alwaysAllow",
    "allow",
)

_AR000_TITLE = "Config file could not be parsed"
_AR000_RECOMMENDATION = "Fix the JSON syntax; use a JSON linter."


def _ar000(path: Path, detail: str, evidence: str) -> Finding:
    return Finding(
        code="AR000",
        severity="low",
        category="config",
        title=_AR000_TITLE,
        detail=detail,
        evidence=evidence[:200],
        file=str(path),
        recommendation=_AR000_RECOMMENDATION,
    )


def _global_config_paths() -> list[Path]:
    """Return candidate global config paths for the current OS.

    Computed dynamically (reading the environment each call) so tests can
    redirect HOME / APPDATA.  Never raises.
    """
    candidates: list[Path] = []
    try:
        env = os.environ
        home_env = env.get("HOME") or env.get("USERPROFILE")
        home = Path(home_env) if home_env else Path.home()

        is_win = sys.platform.startswith("win")
        is_mac = sys.platform == "darwin"

        appdata: Path | None = None
        if is_win:
            appdata_env = env.get("APPDATA")
            appdata = Path(appdata_env) if appdata_env else home / "AppData" / "Roaming"

        # Claude Desktop
        if is_win:
            assert appdata is not None
            candidates.append(appdata / "Claude" / "claude_desktop_config.json")
        elif is_mac:
            candidates.append(
                home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
            )
        else:
            candidates.append(home / ".config" / "Claude" / "claude_desktop_config.json")

        # Cursor
        candidates.append(home / ".cursor" / "mcp.json")

        # Claude Code
        candidates.append(home / ".claude.json")
        candidates.append(home / ".claude" / "settings.json")

        # Windsurf
        if is_win:
            assert appdata is not None
            candidates.append(appdata / "Codeium" / "windsurf" / "mcp_config.json")
        candidates.append(home / ".codeium" / "windsurf" / "mcp_config.json")

        # Cline (VS Code extension globalStorage)
        cline_tail = Path(
            "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"
        )
        if is_win:
            assert appdata is not None
            candidates.append(
                appdata / "Code" / "User" / "globalStorage" / cline_tail
            )
        elif is_mac:
            candidates.append(
                home
                / "Library"
                / "Application Support"
                / "Code"
                / "User"
                / "globalStorage"
                / cline_tail
            )
        else:
            candidates.append(
                home / ".config" / "Code" / "User" / "globalStorage" / cline_tail
            )

        # Gemini CLI
        candidates.append(home / ".gemini" / "settings.json")
    except Exception:  # pragma: no cover - defensive: global paths must never raise
        return candidates
    return candidates


def discover_config_files(
    paths: Sequence[str | Path] | None = None,
    *,
    include_global: bool = True,
) -> list[Path]:
    """Find existing config files from explicit paths and well-known locations.

    - File paths are included as-is (whatever their filename).
    - Directory paths are searched for the well-known project config names.
    - With ``include_global`` the OS-specific user config files are appended.
    Results are deduplicated by resolved path while preserving order and
    only existing files are returned.  Missing/unreadable paths never raise.
    """
    if paths is None:
        raw_paths: list[str | Path] = ["."]
    elif isinstance(paths, (str, Path, os.PathLike)):
        raw_paths = [paths]
    else:
        raw_paths = list(paths)

    candidates: list[Path] = []
    for raw in raw_paths:
        try:
            p = Path(raw)
            if p.is_file():
                candidates.append(p)
            elif p.is_dir():
                for rel in _PROJECT_CONFIGS:
                    candidates.append(p / rel)
        except (OSError, ValueError):
            continue

    if include_global:
        candidates.extend(_global_config_paths())

    result: list[Path] = []
    seen: set[str] = set()
    for candidate in candidates:
        try:
            if not candidate.is_file():
                continue
            key = os.path.normcase(str(candidate.resolve()))
        except (OSError, ValueError, RuntimeError):
            continue
        if key in seen:
            continue
        seen.add(key)
        result.append(candidate)
    return result


def _coerce_str_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value]


def _coerce_str_dict(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): str(v) for k, v in value.items()}


def _str_or_none(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def _extract_entries(data: dict[str, Any], path: Path) -> list[tuple[str, dict[str, Any]]]:
    """Extract (name, entry) pairs from all supported config shapes."""
    entries: list[tuple[str, dict[str, Any]]] = []

    def add_mapping(mapping: Any) -> None:
        if not isinstance(mapping, dict):
            return
        for raw_name, entry in mapping.items():
            if not isinstance(entry, dict):
                continue
            if not isinstance(raw_name, str):
                continue
            if not raw_name.strip():
                continue
            entries.append((raw_name, entry))

    add_mapping(data.get("mcpServers"))
    add_mapping(data.get("servers"))

    nested_mcp = data.get("mcp")
    if isinstance(nested_mcp, dict):
        add_mapping(nested_mcp.get("servers"))

    projects = data.get("projects")
    if isinstance(projects, dict):
        for project in projects.values():
            if isinstance(project, dict):
                add_mapping(project.get("mcpServers"))

    # A file that is itself a single server entry.
    if "command" in data or "url" in data:
        name = path.stem or path.name or "server"
        entries.append((name, data))

    return entries


def _entry_to_server(name: str, entry: dict[str, Any], path: Path) -> ServerSpec:
    command = _str_or_none(entry.get("command"))
    url = _str_or_none(entry.get("url"))

    transport: str | None = None
    for key in ("type", "transport"):
        raw_transport = entry.get(key)
        if isinstance(raw_transport, str):
            normalised = _TRANSPORT_MAP.get(raw_transport)
            if normalised is not None:
                transport = normalised
                break
    if transport is None:
        if command:
            transport = "stdio"
        elif url:
            transport = "http"
        else:
            transport = "unknown"

    auto_approve: list[str] = []
    for key in _AUTO_APPROVE_KEYS:
        if key in entry:
            auto_approve = _coerce_str_list(entry[key])
            break

    disabled = bool(entry.get("disabled")) or (entry.get("enabled") is False)

    return ServerSpec(
        name=name,
        source_file=str(path),
        transport=transport,
        command=command,
        args=_coerce_str_list(entry.get("args")),
        env=_coerce_str_dict(entry.get("env")),
        url=url,
        headers=_coerce_str_dict(entry.get("headers")) if url else {},
        auto_approve=auto_approve,
        disabled=disabled,
        raw=entry,
    )


def load_config_file(path: str | Path) -> tuple[list[ServerSpec], list[Finding]]:
    """Parse one config file into ServerSpec objects.

    Returns ``([], [AR000 finding])`` for unreadable files, invalid JSON, or
    JSON roots that are not objects.
    """
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError, ValueError) as exc:
        return [], [
            _ar000(
                p,
                f"Could not read config file {p}: {exc}",
                str(exc),
            )
        ]

    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError) as exc:
        return [], [
            _ar000(
                p,
                f"Could not parse config file {p}: {exc}",
                str(exc),
            )
        ]

    if not isinstance(data, dict):
        kind = type(data).__name__
        return [], [
            _ar000(
                p,
                f"Config file {p} must contain a JSON object at the top level, got {kind}.",
                f"top-level JSON value is {kind}, expected object",
            )
        ]

    servers = [
        _entry_to_server(name, entry, p)
        for name, entry in _extract_entries(data, p)
    ]
    return servers, []


def load_servers(
    paths: Sequence[str | Path] | None = None,
    *,
    include_global: bool = True,
) -> tuple[list[ServerSpec], list[str], list[Finding]]:
    """Discover and load all config files.

    Returns ``(servers, files_scanned, findings)`` where ``files_scanned`` is
    the list of discovered existing file paths as strings and ``findings``
    contains parse errors (AR000).
    """
    files = discover_config_files(paths, include_global=include_global)
    servers: list[ServerSpec] = []
    files_scanned: list[str] = []
    findings: list[Finding] = []

    for file_path in files:
        file_servers, file_findings = load_config_file(file_path)
        servers.extend(file_servers)
        findings.extend(file_findings)
        files_scanned.append(str(file_path))

    return servers, files_scanned, findings
