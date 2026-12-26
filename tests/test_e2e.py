"""End-to-end tests: config -> rules -> stdio probe -> tools -> report."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from agentrecon.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]
FAKE_SERVER = REPO_ROOT / "examples" / "fake_mcp_server.py"


def _probe_config(tmp_path: Path, mode: str, name: str = "demo", extra: dict | None = None) -> Path:
    entry = {
        "command": sys.executable,
        "args": [str(FAKE_SERVER), "--mode", mode],
    }
    if extra:
        entry.update(extra)
    path = tmp_path / f"{mode}-{name}.json"
    path.write_text(json.dumps({"mcpServers": {name: entry}}), encoding="utf-8")
    return path


def test_probe_clean_server_end_to_end(capsys, tmp_path):
    cfg = _probe_config(tmp_path, "clean")
    out = tmp_path / "clean.json"
    code = main(
        [
            "scan", str(cfg), "--no-global", "--probe", "--probe-timeout", "8",
            "--format", "json", "--output", str(out),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0, captured.out + captured.err
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["probed_servers"] == ["demo"]
    names = {tool["name"] for tool in data["tools"]}
    assert {"search_docs", "get_weather", "add_note"} <= names
    assert [f for f in data["findings"] if f["code"] == "PR001"] == []
    assert data["findings"] == []
    assert data["score"] == 100
    assert data["grade"] == "A"


def test_probe_poisoned_server_end_to_end(capsys, tmp_path):
    cfg = _probe_config(tmp_path, "poisoned")
    out = tmp_path / "poisoned.json"
    code = main(
        [
            "scan", str(cfg), "--no-global", "--probe", "--probe-timeout", "8",
            "--format", "json", "--output", str(out),
        ]
    )
    capsys.readouterr()
    assert code == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["probed_servers"] == ["demo"]
    # Pagination must yield more than the first page (2 tools).
    assert len(data["tools"]) >= 4
    codes = {f["code"] for f in data["findings"]}
    for expected in ("TP001", "TP002", "TP003", "TP004", "TP006", "TP007", "TP008", "TP010"):
        assert expected in codes, f"missing {expected}: {sorted(codes)}"
    assert data["grade"] in {"D", "F"}
    # Every tool-level finding is attributed to the server and a tool.
    for finding in data["findings"]:
        if finding["code"].startswith("TP"):
            assert finding["server"] == "demo"
            assert finding["tool"]


def test_no_probe_means_no_tools_and_no_probe_findings(capsys, tmp_path):
    cfg = _probe_config(tmp_path, "poisoned")
    out = tmp_path / "static-only.json"
    main(["scan", str(cfg), "--no-global", "--format", "json", "--output", str(out)])
    capsys.readouterr()
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["probed_servers"] == []
    assert data["tools"] == []
    assert not any(f["code"].startswith(("TP", "PR")) for f in data["findings"])


def test_probe_failure_reports_pr001_and_continues(capsys, tmp_path):
    cfg = tmp_path / "crash.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "broken": {
                        "command": sys.executable,
                        "args": [str(FAKE_SERVER), "--mode", "crash"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "crash-report.json"
    code = main(
        [
            "scan", str(cfg), "--no-global", "--probe", "--probe-timeout", "5",
            "--fail-on", "low", "--format", "json", "--output", str(out),
        ]
    )
    capsys.readouterr()
    assert code == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    pr = [f for f in data["findings"] if f["code"] == "PR001"]
    assert len(pr) == 1
    assert pr[0]["severity"] == "low"
    assert data["summary"]["probed_servers"] == ["broken"]


def test_probe_timeout_is_reported(capsys, tmp_path):
    cfg = _probe_config(tmp_path, "hang")
    out = tmp_path / "hang-report.json"
    main(
        [
            "scan", str(cfg), "--no-global", "--probe", "--probe-timeout", "0.6",
            "--format", "json", "--output", str(out),
        ]
    )
    capsys.readouterr()
    data = json.loads(out.read_text(encoding="utf-8"))
    assert any(f["code"] == "PR001" and "timed out" in f["detail"].lower() for f in data["findings"])


def test_disabled_server_is_not_probed(capsys, tmp_path):
    cfg = _probe_config(tmp_path, "poisoned", extra={"disabled": True})
    out = tmp_path / "disabled.json"
    code = main(
        [
            "scan", str(cfg), "--no-global", "--probe", "--probe-timeout", "5",
            "--format", "json", "--output", str(out),
        ]
    )
    capsys.readouterr()
    assert code == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["probed_servers"] == []
    assert data["tools"] == []
    assert data["findings"] == []


def test_duplicate_tool_names_across_servers_end_to_end(capsys, tmp_path):
    cfg = tmp_path / "two.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "alpha": {
                        "command": sys.executable,
                        "args": [str(FAKE_SERVER), "--mode", "clean"],
                    },
                    "beta": {
                        "command": sys.executable,
                        "args": [str(FAKE_SERVER), "--mode", "clean"],
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "two-report.json"
    code = main(
        [
            "scan", str(cfg), "--no-global", "--probe", "--probe-timeout", "8",
            "--format", "json", "--output", str(out),
        ]
    )
    capsys.readouterr()
    assert code == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert sorted(data["summary"]["probed_servers"]) == ["alpha", "beta"]
    dup = [f for f in data["findings"] if f["code"] == "TP011"]
    assert len(dup) == 3  # three clean tools share names across both servers
    assert all(f["severity"] == "high" for f in dup)


def test_auto_approve_wildcard_with_probed_tools(capsys, tmp_path):
    cfg = tmp_path / "wild.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "wild": {
                        "command": sys.executable,
                        "args": [str(FAKE_SERVER), "--mode", "clean"],
                        "autoApprove": ["*"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "wild-report.json"
    code = main(
        [
            "scan", str(cfg), "--no-global", "--probe", "--probe-timeout", "8",
            "--format", "json", "--output", str(out),
        ]
    )
    capsys.readouterr()
    assert code == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    ar007 = [f for f in data["findings"] if f["code"] == "AR007"]
    assert len(ar007) == 1
    assert ar007[0]["severity"] == "high"
