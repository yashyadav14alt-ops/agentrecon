"""Offline tests for scripts/benchmark_public_configs.py (no network, no clones)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "benchmark_public_configs.py"


def _load_script():
    spec = importlib.util.spec_from_file_location("benchmark_public_configs", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_extract_configs_from_markdown_and_json(tmp_path):
    module = _load_script()
    repo = tmp_path / "repo"
    (repo / "docs").mkdir(parents=True)
    (repo / "docs" / "README.md").write_text(
        "# Demo\n\n"
        "```json\n"
        '{"mcpServers": {"demo": {"command": "npx", "args": ["-y", "@scope/demo"]}}}\n'
        "```\n\n"
        "```json\n"
        '{"unrelated": true}\n'
        "```\n\n"
        "```jsonc\n"
        '{"servers": {"remote": {"type": "http", "url": "https://example.invalid/mcp"}}}\n'
        "```\n",
        encoding="utf-8",
    )
    (repo / "mcp.json").write_text(
        json.dumps({"mcpServers": {"pinned": {"command": "npx", "args": ["@scope/pkg@1.2.3"]}}}),
        encoding="utf-8",
    )
    # Invalid JSON and non-config JSON must be skipped.
    (repo / "broken.json").write_text("{not json", encoding="utf-8")
    (repo / "package.json").write_text('{"name": "demo"}', encoding="utf-8")

    out = tmp_path / "extracted"
    count = module.extract_configs(repo, out, "demo")
    assert count == 3
    files = sorted(out.glob("demo__*.json"))
    assert len(files) == 3

    parsed = 0
    findings = []
    for path in files:
        servers, found = module.scan_snippet(path)
        parsed += servers
        findings.extend(found)
    assert parsed == 3
    codes = sorted(f[0] for f in findings)
    assert "AR002" in codes  # unpinned @scope/demo
    assert all(code != "AR002" for code, server, *_ in findings if server == "pinned")


def test_extract_configs_skips_git_and_node_modules(tmp_path):
    module = _load_script()
    repo = tmp_path / "repo"
    for skip_dir in (".git", "node_modules"):
        d = repo / skip_dir
        d.mkdir(parents=True)
        (d / "README.md").write_text(
            '```json\n{"mcpServers": {"x": {"command": "node", "args": ["a.js"]}}}\n```\n',
            encoding="utf-8",
        )
    out = tmp_path / "out"
    assert module.extract_configs(repo, out, "repo") == 0
    assert list(out.glob("*.json")) == []
