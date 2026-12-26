"""CLI tests for AgentRecon (argument handling, exit codes, output routing)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from agentrecon import __version__
from agentrecon.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]
VULNERABLE = REPO_ROOT / "examples" / "vulnerable_mcp.json"


def _write(path: Path, data: dict) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _stdio_server(name: str = "docs", **overrides) -> dict:
    entry = {
        "command": "npx",
        "args": ["-y", "@example/docs-mcp@1.2.3"],
        "env": {"LOG_LEVEL": "info"},
    }
    entry.update(overrides)
    return {name: entry}


def test_version_flag_prints_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert __version__ in out
    assert "AgentRecon" in out


def test_no_command_shows_help_and_returns_2(capsys):
    assert main([]) == 2
    out = capsys.readouterr().out
    assert "usage: agentrecon" in out
    assert "scan" in out and "rules" in out


def test_rules_console_lists_all_rule_codes(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    out.encode("ascii")  # console output must be ASCII-safe
    for code in ("AR000", "AR001", "AR002", "AR003", "AR004", "AR005", "AR006", "AR007", "AR008", "AR009", "TP001", "TP011", "TP013", "PR001"):
        assert code in out


def test_rules_json_is_valid(capsys):
    assert main(["rules", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    codes = {rule["code"] for rule in data}
    assert {"AR001", "TP001", "PR001"} <= codes
    for rule in data:
        assert set(rule) >= {"code", "title", "severity", "category", "description", "recommendation"}
        assert rule["severity"] in {"critical", "high", "medium", "low", "info"}


def test_scan_vulnerable_config_fails_with_default_threshold(capsys, tmp_path):
    code = main(["scan", str(VULNERABLE), "--no-global", "--no-color"])
    assert code == 1
    captured = capsys.readouterr()
    out = captured.out
    out.encode("ascii")
    for expected in ("AR001", "AR002", "AR003", "AR005", "AR006", "AR008", "AR009"):
        assert expected in out
    assert "Result: FAIL (threshold: high)" in out
    assert "Score:" in out
    # Raw example secret must never appear in output.
    assert "ghp_EXAMPLE000000000000000000000000000000" not in out


def test_scan_clean_config_passes(capsys, tmp_path):
    cfg = _write(tmp_path / "clean.json", {"mcpServers": _stdio_server()})
    assert main(["scan", str(cfg), "--no-global", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "No findings." in out
    assert "Score: 100/100 (A)" in out
    assert "Result: PASS (threshold: high)" in out


def test_fail_on_critical_ignores_high_only(capsys, tmp_path):
    cfg = _write(
        tmp_path / "high.json",
        {"mcpServers": {"shell": {"command": "bash", "args": ["-c", "echo hi"]}}},
    )
    assert main(["scan", str(cfg), "--no-global", "--fail-on", "critical", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "AR003" in out
    assert "PASS (threshold: critical)" in out


def test_fail_on_never_always_passes(capsys):
    assert main(["scan", str(VULNERABLE), "--no-global", "--fail-on", "never", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "Result: PASS" in out


def test_fail_on_low_catches_low_findings(capsys, tmp_path):
    # AR002 is medium; no high/critical here, so default high passes but low fails.
    cfg = _write(
        tmp_path / "medium.json",
        {"mcpServers": _stdio_server(args=["-y", "@example/docs-mcp"])},
    )
    assert main(["scan", str(cfg), "--no-global", "--fail-on", "low", "--no-color"]) == 1
    capsys.readouterr()
    assert main(["scan", str(cfg), "--no-global", "--fail-on", "high", "--no-color"]) == 0
    capsys.readouterr()


def test_missing_path_returns_2(capsys, tmp_path):
    missing = tmp_path / "does-not-exist.json"
    assert main(["scan", str(missing), "--no-global"]) == 2
    err = capsys.readouterr().err
    assert "path not found" in err


def test_nonpositive_probe_timeout_returns_2(capsys, tmp_path):
    cfg = _write(tmp_path / "clean.json", {"mcpServers": _stdio_server()})
    assert main(["scan", str(cfg), "--no-global", "--probe", "--probe-timeout", "0"]) == 2
    assert "probe-timeout" in capsys.readouterr().err


def test_json_output_file_is_parseable_and_summary_printed(capsys, tmp_path):
    out_file = tmp_path / "out" / "report.json"
    code = main(["scan", str(VULNERABLE), "--no-global", "--format", "json", "--output", str(out_file)])
    assert code == 1
    captured = capsys.readouterr()
    assert "Report written" in captured.out
    assert "Result: FAIL (threshold: high)" in captured.out
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["tool"] == "agentrecon"
    assert data["score"] < 100
    assert all("weight" in f for f in data["findings"])


def test_json_stdout_is_pure_json_summary_on_stderr(capsys):
    code = main(["scan", str(VULNERABLE), "--no-global", "--format", "json"])
    assert code == 1
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["findings"]
    assert "Result: FAIL" in captured.err


def test_markdown_and_html_output_files(capsys, tmp_path):
    md = tmp_path / "report.md"
    html = tmp_path / "report.html"
    sarif = tmp_path / "report.sarif"
    assert main(["scan", str(VULNERABLE), "--no-global", "--format", "markdown", "--output", str(md)]) == 1
    assert main(["scan", str(VULNERABLE), "--no-global", "--format", "html", "--output", str(html)]) == 1
    assert main(["scan", str(VULNERABLE), "--no-global", "--format", "sarif", "--output", str(sarif)]) == 1
    capsys.readouterr()
    assert md.read_text(encoding="utf-8").startswith("#")
    html_text = html.read_text(encoding="utf-8").lower()
    assert html_text.startswith("<!doctype html>")
    sarif_data = json.loads(sarif.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert sarif_data["runs"][0]["results"]


def test_unknown_format_rejected_by_argparse(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["scan", str(VULNERABLE), "--format", "xml"])
    assert exc.value.code == 2


def test_module_entrypoint_runs(capsys):
    proc = subprocess.run(
        [sys.executable, "-m", "agentrecon", "rules", "--format", "json"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert any(rule["code"] == "TP001" for rule in data)
