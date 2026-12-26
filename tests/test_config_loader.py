"""Unit tests for agentrecon.config_loader (stdlib only, no network)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from agentrecon.config_loader import (
    RULES,
    discover_config_files,
    load_config_file,
    load_servers,
)

PROJECT_CONFIG_NAMES = (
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


@pytest.fixture(autouse=True)
def _isolate_global_env(tmp_path_factory, monkeypatch):
    """Keep real user global configs out of every test."""
    fake_home = tmp_path_factory.mktemp("isolated_home")
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.setenv("APPDATA", str(fake_home / "AppData" / "Roaming"))
    return fake_home


def write_json(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def write_text(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Config shapes
# ---------------------------------------------------------------------------


def test_mcp_servers_top_level_shape(tmp_path):
    entry = {"command": "npx", "args": ["-y", "pkg"], "env": {"A": "b"}}
    path = write_json(tmp_path / "cfg.json", {"mcpServers": {"s1": entry}})
    servers, findings = load_config_file(path)
    assert findings == []
    assert len(servers) == 1
    s = servers[0]
    assert s.name == "s1"
    assert s.source_file == str(path)
    assert s.transport == "stdio"
    assert s.command == "npx"
    assert s.args == ["-y", "pkg"]
    assert s.env == {"A": "b"}
    assert s.url is None
    assert s.headers == {}
    assert s.auto_approve == []
    assert s.disabled is False
    assert s.raw == entry


def test_servers_vscode_shape(tmp_path):
    path = write_json(
        tmp_path / "mcp.json",
        {"servers": {"remote": {"url": "https://example.test/mcp", "headers": {"X-K": "v"}}}},
    )
    servers, findings = load_config_file(path)
    assert findings == []
    assert [s.name for s in servers] == ["remote"]
    s = servers[0]
    assert s.transport == "http"
    assert s.url == "https://example.test/mcp"
    assert s.headers == {"X-K": "v"}
    assert s.command is None


def test_nested_mcp_servers_shape(tmp_path):
    path = write_json(
        tmp_path / "nested.json",
        {"mcp": {"servers": {"local": {"command": "python", "args": ["srv.py"]}}}},
    )
    servers, findings = load_config_file(path)
    assert findings == []
    assert [s.name for s in servers] == ["local"]
    assert servers[0].transport == "stdio"
    assert servers[0].command == "python"


def test_top_level_single_server_entry_uses_file_stem(tmp_path):
    path = write_json(
        tmp_path / "my_server.json",
        {"command": "python", "args": ["server.py"], "env": {"MODE": "test"}},
    )
    servers, findings = load_config_file(path)
    assert findings == []
    assert len(servers) == 1
    s = servers[0]
    assert s.name == "my_server"
    assert s.source_file == str(path)
    assert s.transport == "stdio"
    assert s.command == "python"
    assert s.args == ["server.py"]
    assert s.env == {"MODE": "test"}


def test_top_level_single_url_entry(tmp_path):
    path = write_json(tmp_path / "remote.json", {"url": "https://example.test/mcp"})
    servers, findings = load_config_file(path)
    assert findings == []
    assert len(servers) == 1
    assert servers[0].name == "remote"
    assert servers[0].transport == "http"
    assert servers[0].url == "https://example.test/mcp"


def test_claude_json_projects_mcp_servers(tmp_path):
    path = write_json(
        tmp_path / ".claude.json",
        {
            "mcpServers": {"global": {"command": "python", "args": ["g.py"]}},
            "projects": {
                "/project/one": {
                    "mcpServers": {"local": {"command": "node", "args": ["l.js"]}}
                },
                "/project/two": {"otherSetting": True},
                "/project/three": "not-an-object",
                "/project/four": {
                    "mcpServers": {
                        "nested": {"url": "https://example.test/nested"},
                        "": {"command": "ignored"},
                        "bad": "not-a-dict",
                    }
                },
            },
        },
    )
    servers, findings = load_config_file(path)
    assert findings == []
    assert [s.name for s in servers] == ["global", "local", "nested"]
    assert all(s.source_file == str(path) for s in servers)
    assert [s.transport for s in servers] == ["stdio", "stdio", "http"]


def test_all_container_shapes_in_one_file_preserve_order(tmp_path):
    path = write_json(
        tmp_path / "mixed.json",
        {
            "mcpServers": {"a": {"command": "a"}},
            "servers": {"b": {"command": "b"}},
            "mcp": {"servers": {"c": {"command": "c"}}},
            "projects": {"/p": {"mcpServers": {"d": {"command": "d"}}}},
        },
    )
    servers, findings = load_config_file(path)
    assert findings == []
    assert [s.name for s in servers] == ["a", "b", "c", "d"]


# ---------------------------------------------------------------------------
# Transports
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "entry, expected",
    [
        ({"type": "stdio", "command": "x"}, "stdio"),
        ({"type": "http", "url": "https://x"}, "http"),
        ({"type": "sse", "url": "https://x"}, "sse"),
        ({"type": "streamable-http", "url": "https://x"}, "http"),
        ({"type": "streamableHttp", "url": "https://x"}, "http"),
        ({"transport": "stdio", "command": "x"}, "stdio"),
        ({"transport": "http", "url": "https://x"}, "http"),
        ({"transport": "sse", "url": "https://x"}, "sse"),
        ({"transport": "streamable-http", "url": "https://x"}, "http"),
        ({"transport": "streamableHttp", "url": "https://x"}, "http"),
        ({"command": "x"}, "stdio"),
        ({"url": "https://x"}, "http"),
        ({"name": "neither"}, "unknown"),
        # Explicit type wins over inference.
        ({"type": "sse", "command": "x", "url": "https://x"}, "sse"),
        ({"transport": "http", "command": "x"}, "http"),
        # Unrecognised explicit type falls back to inference.
        ({"type": "websocket", "url": "https://x"}, "http"),
        ({"type": "", "command": "x"}, "stdio"),
    ],
)
def test_transport_normalisation(tmp_path, entry, expected):
    path = write_json(tmp_path / "t.json", {"mcpServers": {"s": entry}})
    servers, findings = load_config_file(path)
    assert findings == []
    assert servers[0].transport == expected


# ---------------------------------------------------------------------------
# Auto-approve
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("key", ["autoApprove", "auto_approve", "alwaysAllow", "allow"])
def test_auto_approve_key_variants(tmp_path, key):
    path = write_json(
        tmp_path / "a.json",
        {"mcpServers": {"s": {"command": "x", key: ["read", "write"]}}},
    )
    servers, findings = load_config_file(path)
    assert findings == []
    assert servers[0].auto_approve == ["read", "write"]


def test_auto_approve_precedence_and_coercion(tmp_path):
    path = write_json(
        tmp_path / "a.json",
        {
            "mcpServers": {
                "first_present_empty": {
                    "command": "x",
                    "autoApprove": [],
                    "allow": ["later"],
                },
                "first_present_non_list": {
                    "command": "x",
                    "autoApprove": "yes",
                    "allow": ["later"],
                },
                "coerces_items": {
                    "command": "x",
                    "alwaysAllow": [1, True, "tool"],
                },
                "snake": {"command": "x", "auto_approve": ["t1", "t2"], "allow": ["z"]},
                "missing": {"command": "x"},
                "non_list_only": {"command": "x", "allow": {"a": 1}},
            }
        },
    )
    servers, findings = load_config_file(path)
    assert findings == []
    by_name = {s.name: s for s in servers}
    assert by_name["first_present_empty"].auto_approve == []
    assert by_name["first_present_non_list"].auto_approve == []
    assert by_name["coerces_items"].auto_approve == ["1", "True", "tool"]
    assert by_name["snake"].auto_approve == ["t1", "t2"]
    assert by_name["missing"].auto_approve == []
    assert by_name["non_list_only"].auto_approve == []


# ---------------------------------------------------------------------------
# disabled / enabled
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "entry, expected",
    [
        ({"command": "x"}, False),
        ({"command": "x", "disabled": False}, False),
        ({"command": "x", "disabled": True}, True),
        ({"command": "x", "disabled": 1}, True),
        ({"command": "x", "disabled": "yes"}, True),
        ({"command": "x", "enabled": True}, False),
        ({"command": "x", "enabled": False}, True),
        ({"command": "x", "enabled": False, "disabled": False}, True),
        ({"command": "x", "enabled": True, "disabled": True}, True),
    ],
)
def test_disabled_and_enabled(tmp_path, entry, expected):
    path = write_json(tmp_path / "d.json", {"mcpServers": {"s": entry}})
    servers, findings = load_config_file(path)
    assert findings == []
    assert servers[0].disabled is expected


# ---------------------------------------------------------------------------
# Normalisation / coercion
# ---------------------------------------------------------------------------


def test_args_env_headers_command_url_coercion(tmp_path):
    path = write_json(
        tmp_path / "coerce.json",
        {
            "mcpServers": {
                "local": {
                    "command": "  python  ",
                    "args": [1, True, 2.5, "x"],
                    "env": {"PORT": 8080, "DEBUG": True, "TEXT": "ok"},
                },
                "remote": {
                    "url": "  https://example.test/mcp  ",
                    "headers": {"X-Num": 7, "X-Flag": False},
                    "env": {"K": 5},
                    "args": "not-a-list",
                },
            }
        },
    )
    servers, findings = load_config_file(path)
    assert findings == []
    by_name = {s.name: s for s in servers}
    local = by_name["local"]
    assert local.command == "python"
    assert local.args == ["1", "True", "2.5", "x"]
    assert local.env == {"PORT": "8080", "DEBUG": "True", "TEXT": "ok"}
    assert local.url is None
    assert local.headers == {}

    remote = by_name["remote"]
    assert remote.url == "https://example.test/mcp"
    assert remote.headers == {"X-Num": "7", "X-Flag": "False"}
    assert remote.env == {"K": "5"}
    assert remote.args == []
    assert remote.transport == "http"


def test_malformed_container_types_are_tolerated(tmp_path):
    path = write_json(
        tmp_path / "malformed.json",
        {
            "mcpServers": {
                "s": {
                    "command": "   ",
                    "args": {"not": "list"},
                    "env": ["not", "dict"],
                    "headers": "not-a-dict",
                    "url": "https://example.test/mcp",
                },
                "s2": {
                    "command": 123,
                    "url": 456,
                    "args": None,
                    "env": None,
                    "autoApprove": None,
                },
            }
        },
    )
    servers, findings = load_config_file(path)
    assert findings == []
    by_name = {s.name: s for s in servers}
    s = by_name["s"]
    assert s.command is None
    assert s.args == []
    assert s.env == {}
    assert s.headers == {}
    assert s.transport == "http"
    assert s.url == "https://example.test/mcp"
    s2 = by_name["s2"]
    assert s2.command is None
    assert s2.url is None
    assert s2.args == []
    assert s2.env == {}
    assert s2.auto_approve == []
    assert s2.transport == "unknown"


def test_headers_dropped_without_url(tmp_path):
    path = write_json(
        tmp_path / "h.json",
        {"mcpServers": {"s": {"command": "x", "headers": {"Authorization": "Bearer t"}}}},
    )
    servers, findings = load_config_file(path)
    assert findings == []
    assert servers[0].headers == {}


def test_empty_entries_and_names_skipped(tmp_path):
    path = write_json(
        tmp_path / "empty.json",
        {
            "mcpServers": {
                "": {"command": "skipped"},
                "   ": {"command": "skipped2"},
                "non_dict_string": "oops",
                "non_dict_list": [1, 2],
                "non_dict_null": None,
                "ghost": {},
            }
        },
    )
    servers, findings = load_config_file(path)
    assert findings == []
    assert [s.name for s in servers] == ["ghost"]
    ghost = servers[0]
    assert ghost.transport == "unknown"
    assert ghost.command is None
    assert ghost.url is None
    assert ghost.disabled is False


def test_empty_containers_and_empty_object(tmp_path):
    for data in ({"mcpServers": {}}, {"servers": {}}, {"mcp": {"servers": {}}}, {}, {"projects": {}}):
        path = write_json(tmp_path / "empty_container.json", data)
        servers, findings = load_config_file(path)
        assert servers == []
        assert findings == []

    path = write_json(tmp_path / "non_dict_containers.json", {"mcpServers": [], "servers": "x", "mcp": {"servers": 3}, "projects": []})
    servers, findings = load_config_file(path)
    assert servers == []
    assert findings == []


def test_utf8_bom_is_accepted(tmp_path):
    path = tmp_path / "bom.json"
    path.write_bytes(b"\xef\xbb\xbf" + json.dumps({"mcpServers": {"s": {"command": "x"}}}).encode("utf-8"))
    servers, findings = load_config_file(path)
    assert findings == []
    assert [s.name for s in servers] == ["s"]


# ---------------------------------------------------------------------------
# Errors: AR000
# ---------------------------------------------------------------------------


def test_invalid_json_returns_ar000(tmp_path):
    path = write_text(tmp_path / "broken.json", '{"mcpServers": {"a": ')
    servers, findings = load_config_file(path)
    assert servers == []
    assert len(findings) == 1
    f = findings[0]
    assert f.code == "AR000"
    assert f.severity == "low"
    assert f.category == "config"
    assert f.title == "Config file could not be parsed"
    assert f.file == str(path)
    assert f.recommendation == "Fix the JSON syntax; use a JSON linter."
    assert f.detail
    assert f.evidence
    assert len(f.evidence) <= 200


def test_empty_file_is_invalid_json(tmp_path):
    path = write_text(tmp_path / "blank.json", "   \n")
    servers, findings = load_config_file(path)
    assert servers == []
    assert len(findings) == 1
    assert findings[0].code == "AR000"
    assert findings[0].file == str(path)


@pytest.mark.parametrize(
    "payload",
    [
        "[]",
        '"just a string"',
        "123",
        "null",
        "true",
        '["mcpServers"]',
    ],
)
def test_non_dict_root_returns_ar000(tmp_path, payload):
    path = write_text(tmp_path / "root.json", payload)
    servers, findings = load_config_file(path)
    assert servers == []
    assert len(findings) == 1
    f = findings[0]
    assert f.code == "AR000"
    assert f.severity == "low"
    assert f.category == "config"
    assert f.title == "Config file could not be parsed"
    assert f.file == str(path)
    assert f.recommendation == "Fix the JSON syntax; use a JSON linter."
    assert f.detail
    assert f.evidence
    assert len(f.evidence) <= 200


def test_missing_file_returns_ar000(tmp_path):
    path = tmp_path / "does_not_exist.json"
    servers, findings = load_config_file(path)
    assert servers == []
    assert len(findings) == 1
    assert findings[0].code == "AR000"
    assert findings[0].file == str(path)
    assert findings[0].evidence


def test_rules_mapping_is_empty_dict():
    assert isinstance(RULES, dict)
    assert RULES == {}


# ---------------------------------------------------------------------------
# File / directory discovery
# ---------------------------------------------------------------------------


def test_project_directory_discovery_order_and_explicit_file(tmp_path):
    project = tmp_path / "project"
    for rel in PROJECT_CONFIG_NAMES:
        write_json(project / rel, {"mcpServers": {}})
    explicit = write_json(tmp_path / "custom_name.txt", {"mcpServers": {}})

    got = discover_config_files([explicit, project], include_global=False)
    expected = [explicit] + [project / rel for rel in PROJECT_CONFIG_NAMES]
    assert got == expected


def test_discovery_dedupes_by_resolved_path(tmp_path, monkeypatch):
    project = tmp_path / "proj"
    mcp = write_json(project / ".mcp.json", {"mcpServers": {}})
    monkeypatch.chdir(project)

    got = discover_config_files(["./.mcp.json", ".", str(mcp)], include_global=False)
    assert len(got) == 1
    assert got[0].resolve() == mcp.resolve()


def test_discovery_default_current_directory(tmp_path, monkeypatch):
    project = tmp_path / "cwd"
    write_json(project / ".mcp.json", {"mcpServers": {}})
    write_json(project / ".gemini/settings.json", {"mcpServers": {}})
    monkeypatch.chdir(project)

    got = discover_config_files(include_global=False)
    assert got == [Path(".mcp.json"), Path(".gemini/settings.json")]


def test_discovery_ignores_missing_paths_and_directories_named_like_files(tmp_path):
    # Missing explicit path
    assert discover_config_files([tmp_path / "missing.json"], include_global=False) == []
    # A directory where a config file would be is not returned as a file.
    project = tmp_path / "project"
    (project / ".mcp.json").mkdir(parents=True)
    got = discover_config_files([project], include_global=False)
    assert got == []


def test_discovery_empty_paths_without_globals(tmp_path):
    assert discover_config_files([], include_global=False) == []


# ---------------------------------------------------------------------------
# Global discovery
# ---------------------------------------------------------------------------


def test_global_paths_windows(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    home = tmp_path / "win_home"
    appdata = tmp_path / "appdata"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("APPDATA", str(appdata))

    expected = [
        appdata / "Claude" / "claude_desktop_config.json",
        home / ".cursor" / "mcp.json",
        home / ".claude.json",
        home / ".claude" / "settings.json",
        appdata / "Codeium" / "windsurf" / "mcp_config.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
        appdata / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json",
        home / ".gemini" / "settings.json",
    ]
    for p in expected:
        write_json(p, {"mcpServers": {}})
    # Decoys for other OSes should not be picked up on Windows.
    write_json(home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json", {})
    write_json(home / ".config" / "Claude" / "claude_desktop_config.json", {})
    write_json(home / ".config" / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json", {})

    got = discover_config_files([], include_global=True)
    assert [p.resolve() for p in got] == [p.resolve() for p in expected]


def test_global_paths_windows_without_appdata_falls_back_to_home(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    home = tmp_path / "win_home2"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("APPDATA", raising=False)

    claude = write_json(home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json", {})
    got = discover_config_files([], include_global=True)
    assert [p.resolve() for p in got] == [claude.resolve()]


def test_global_paths_macos(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    home = tmp_path / "mac_home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("APPDATA", raising=False)

    expected = [
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        home / ".cursor" / "mcp.json",
        home / ".claude.json",
        home / ".claude" / "settings.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
        home / "Library" / "Application Support" / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json",
        home / ".gemini" / "settings.json",
    ]
    for p in expected:
        write_json(p, {"mcpServers": {}})
    # Linux/Windows decoys.
    write_json(home / ".config" / "Claude" / "claude_desktop_config.json", {})
    write_json(home / ".config" / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json", {})

    got = discover_config_files([], include_global=True)
    assert [p.resolve() for p in got] == [p.resolve() for p in expected]


def test_global_paths_linux(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    home = tmp_path / "linux_home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("APPDATA", raising=False)

    expected = [
        home / ".config" / "Claude" / "claude_desktop_config.json",
        home / ".cursor" / "mcp.json",
        home / ".claude.json",
        home / ".claude" / "settings.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
        home / ".config" / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json",
        home / ".gemini" / "settings.json",
    ]
    for p in expected:
        write_json(p, {"mcpServers": {}})
    # macOS/Windows decoys.
    write_json(home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json", {})

    got = discover_config_files([], include_global=True)
    assert [p.resolve() for p in got] == [p.resolve() for p in expected]


def test_global_missing_and_unreadable_paths_never_raise(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    home = tmp_path / "empty_home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("APPDATA", raising=False)

    # A directory at the location of a global config file is not a file.
    (home / ".claude.json").mkdir(parents=True)
    got = discover_config_files([], include_global=True)
    assert got == []


def test_include_global_false_excludes_user_configs(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    user_cfg = write_json(home / ".cursor" / "mcp.json", {"mcpServers": {}})
    project = tmp_path / "project"
    proj_cfg = write_json(project / ".mcp.json", {"mcpServers": {}})

    got = discover_config_files([project], include_global=False)
    assert got == [proj_cfg]
    assert user_cfg not in got


def test_dedupe_between_explicit_and_global_preserves_first_order(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    cursor = write_json(home / ".cursor" / "mcp.json", {"mcpServers": {}})
    alpha = write_json(tmp_path / "alpha.json", {"mcpServers": {}})

    got = discover_config_files([alpha, cursor], include_global=True)
    assert got == [alpha, cursor]


# ---------------------------------------------------------------------------
# load_servers
# ---------------------------------------------------------------------------


def test_load_servers_aggregates_files_and_findings(tmp_path):
    good1 = write_json(
        tmp_path / "one.json",
        {"mcpServers": {"dup": {"command": "python", "args": ["a.py"]}}},
    )
    bad = write_text(tmp_path / "bad.json", '{"mcpServers": ')
    good2 = write_json(
        tmp_path / "two.json",
        {"servers": {"dup": {"url": "https://example.test/mcp"}}},
    )

    servers, files_scanned, findings = load_servers(
        [good1, bad, good2], include_global=False
    )
    assert files_scanned == [str(good1), str(bad), str(good2)]
    assert [s.name for s in servers] == ["dup", "dup"]
    assert [s.transport for s in servers] == ["stdio", "http"]
    assert servers[0].source_file == str(good1)
    assert servers[1].source_file == str(good2)
    assert len(findings) == 1
    assert findings[0].code == "AR000"
    assert findings[0].file == str(bad)


def test_load_servers_discovers_directory(tmp_path):
    project = tmp_path / "project"
    write_json(project / ".mcp.json", {"mcpServers": {"a": {"command": "x"}}})
    write_json(project / ".gemini/settings.json", {"mcpServers": {"b": {"command": "y"}}})
    write_json(project / ".cursor/mcp.json", {"mcpServers": {"c": {"command": "z"}}})

    servers, files_scanned, findings = load_servers([project], include_global=False)
    assert findings == []
    assert [s.name for s in servers] == ["a", "c", "b"]
    assert files_scanned == [
        str(project / ".mcp.json"),
        str(project / ".cursor/mcp.json"),
        str(project / ".gemini/settings.json"),
    ]


def test_load_servers_empty_when_nothing_found(tmp_path):
    servers, files_scanned, findings = load_servers(
        [tmp_path / "nope"], include_global=False
    )
    assert servers == []
    assert files_scanned == []
    assert findings == []
