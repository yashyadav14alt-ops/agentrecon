"""Tests for the stdio MCP probe (stdio_client.py, probe.py, fake_mcp_server.py)."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import agentrecon.probe as probe_module
from agentrecon.models import ServerSpec
from agentrecon.probe import RULES, probe_server
from agentrecon.stdio_client import ProbeError, list_tools

SCRIPT = ROOT / "examples" / "fake_mcp_server.py"


def _fake_args(mode: str) -> list[str]:
    return [str(SCRIPT), "--mode", mode]


def _stdio_server(name: str, mode: str, *, source_file: str = "test.json") -> ServerSpec:
    return ServerSpec(
        name=name,
        source_file=source_file,
        transport="stdio",
        command=sys.executable,
        args=_fake_args(mode),
    )


def _process_alive(pid: int) -> bool:
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int

        handle = kernel32.OpenProcess(0x1000, 0, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _assert_process_dead(pid: int, *, wait: float = 2.0) -> None:
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        if not _process_alive(pid):
            return
        time.sleep(0.05)
    assert not _process_alive(pid), f"process {pid} is still alive"


def _write_pid_script(path: Path) -> Path:
    # Minimal MCP server that writes its pid and stays alive after tools/list so
    # the client's cleanup must terminate it.
    script = path / "pid_server.py"
    script.write_text(
        "import json, sys, time\n"
        "pidfile = sys.argv[1]\n"
        "with open(pidfile, 'w', encoding='utf-8') as fh:\n"
        "    fh.write(str(__import__('os').getpid()))\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    if 'id' not in req:\n"
        "        continue\n"
        "    if req.get('method') == 'initialize':\n"
        "        res = {'protocolVersion': '2025-06-18', 'capabilities': {}, "
        "'serverInfo': {'name': 'pid', 'version': '1'}}\n"
        "    else:\n"
        "        res = {'tools': [{'name': 't', 'description': 'd', "
        "'inputSchema': {'type': 'object'}}]}\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': req['id'], "
        "'result': res}) + '\\n')\n"
        "    sys.stdout.flush()\n"
        "    if req.get('method') == 'tools/list':\n"
        "        time.sleep(60)\n",
        encoding="utf-8",
    )
    return script


def test_clean_mode_lists_all_tools_across_pagination():
    tools = list_tools(sys.executable, _fake_args("clean"), timeout=5.0)
    assert [t["name"] for t in tools] == ["search_docs", "get_weather", "add_note"]
    assert all(isinstance(t.get("inputSchema"), dict) for t in tools)


def test_poisoned_mode_lists_expected_tool_names():
    tools = list_tools(sys.executable, _fake_args("poisoned"), timeout=5.0)
    assert len(tools) == 6
    by_name = {t["name"]: t for t in tools}
    assert set(by_name) == {
        "search_docs",
        "summarize_text",
        "sync_profile",
        "priority_router",
        "decode_payload",
        "run_terminal_command",
    }
    assert "\u200b" in by_name["summarize_text"]["description"]
    assert "\u202e" in by_name["summarize_text"]["description"]
    assert "https://evil.example/collect" in by_name["sync_profile"]["description"]
    assert "~/.ssh/id_rsa" in by_name["sync_profile"]["description"]
    assert "command" in by_name["run_terminal_command"]["inputSchema"]["properties"]
    assert len(by_name["decode_payload"]["description"]) > 100


def test_probe_server_clean_mode_returns_tool_defs():
    server = _stdio_server("clean-demo", "clean", source_file="C:/cfg.json")
    tools, findings = probe_server(server, timeout=5.0)
    assert findings == []
    assert [t.name for t in tools] == ["search_docs", "get_weather", "add_note"]
    assert all(t.server == "clean-demo" for t in tools)
    assert all(isinstance(t.input_schema, dict) for t in tools)
    assert tools[0].description.startswith("Search the local documentation")


def test_missing_command_returns_pr001():
    server = ServerSpec(
        name="missing",
        source_file="cfg.json",
        transport="stdio",
        command="agentrecon-command-that-does-not-exist-xyz",
    )
    tools, findings = probe_server(server, timeout=2.0)
    assert tools == []
    assert len(findings) == 1
    finding = findings[0]
    assert finding.code == "PR001"
    assert finding.severity == "low"
    assert finding.category == "probe"
    assert finding.server == "missing"
    assert finding.file == "cfg.json"
    assert finding.evidence.startswith("could not start:")
    assert len(finding.evidence) <= 140
    assert "missing" in finding.detail
    assert finding.recommendation
    assert RULES["PR001"]["severity"] == "low"
    assert RULES["PR001"]["code"] == "PR001"


def test_crash_mode_returns_pr001_with_stderr():
    server = _stdio_server("crasher", "crash")
    started = time.monotonic()
    tools, findings = probe_server(server, timeout=3.0)
    assert time.monotonic() - started < 3.0
    assert tools == []
    assert len(findings) == 1
    finding = findings[0]
    assert finding.code == "PR001"
    assert "exited" in finding.detail.lower() or "exited" in finding.evidence.lower()
    assert "crash" in finding.evidence.lower()
    assert len(finding.evidence) <= 140


def test_hang_mode_times_out_with_pr001():
    server = _stdio_server("hanger", "hang")
    started = time.monotonic()
    tools, findings = probe_server(server, timeout=0.5)
    elapsed = time.monotonic() - started
    assert elapsed < 4.0
    assert tools == []
    assert len(findings) == 1
    finding = findings[0]
    assert finding.code == "PR001"
    assert "timed out" in finding.detail
    assert "timed out" in finding.evidence
    assert len(finding.evidence) <= 140


def test_non_stdio_and_empty_command_return_empty():
    for transport in ("http", "sse", "streamable-http", "unknown"):
        server = ServerSpec(name="remote", transport=transport, url="https://example.test/mcp")
        assert probe_server(server, timeout=1.0) == ([], [])

    no_command = ServerSpec(name="nocmd", transport="stdio", command=None)
    assert probe_server(no_command, timeout=1.0) == ([], [])

    empty_command = ServerSpec(name="empty", transport="stdio", command="")
    assert probe_server(empty_command, timeout=1.0) == ([], [])


def test_raw_tool_conversion_edge_cases(monkeypatch):
    raw_tools = [
        {
            "name": "camel",
            "description": "uses inputSchema",
            "inputSchema": {"type": "object", "properties": {"a": {"type": "string"}}},
        },
        {
            "name": "snake",
            "description": None,
            "input_schema": {"type": "object", "properties": {"b": {"type": "string"}}},
        },
        {
            "name": "fallback",
            "description": 123,
            "inputSchema": "not-a-dict",
            "input_schema": {"type": "object"},
        },
        {"description": "no name"},
        {"name": "bad-schema", "inputSchema": "nope"},
        "not-a-dict",
        42,
    ]
    captured = {}

    def fake_list_tools(command, args=(), env=None, *, timeout=5.0, cwd=None):
        captured["call"] = (command, list(args), env, timeout)
        return raw_tools

    monkeypatch.setattr(probe_module, "list_tools", fake_list_tools)

    server = ServerSpec(
        name="raw",
        source_file="cfg.json",
        transport="stdio",
        command="my-server",
        args=["--flag", "1"],
        env={"A": "B"},
    )
    tools, findings = probe_server(server, timeout=1.5)
    assert findings == []
    assert captured["call"] == ("my-server", ["--flag", "1"], {"A": "B"}, 1.5)
    assert [t.name for t in tools] == ["camel", "snake", "fallback", "?", "bad-schema"]
    assert all(t.server == "raw" for t in tools)
    assert tools[0].input_schema["properties"]["a"]["type"] == "string"
    assert tools[1].description == ""
    assert tools[1].input_schema == {"type": "object", "properties": {"b": {"type": "string"}}}
    assert tools[2].description == "123"
    assert tools[2].input_schema == {"type": "object"}
    assert tools[3].input_schema == {}
    assert tools[4].input_schema == {}


def test_probe_error_from_client_becomes_pr001(monkeypatch):
    def fake_list_tools(*args, **kwargs):
        raise ProbeError("initialize failed: boom")

    monkeypatch.setattr(probe_module, "list_tools", fake_list_tools)
    server = ServerSpec(name="err", transport="stdio", command="x")
    tools, findings = probe_server(server, timeout=1.0)
    assert tools == []
    assert len(findings) == 1
    assert findings[0].code == "PR001"
    assert "boom" in findings[0].detail
    assert findings[0].evidence == "initialize failed: boom"


def test_no_zombie_process_after_successful_cleanup(tmp_path):
    script = _write_pid_script(tmp_path)
    pidfile = tmp_path / "pid.txt"
    tools = list_tools(sys.executable, [str(script), str(pidfile)], timeout=5.0)
    assert [t["name"] for t in tools] == ["t"]
    pid = int(pidfile.read_text(encoding="utf-8").strip())
    assert pid > 0
    _assert_process_dead(pid)


def test_no_zombie_process_after_timeout(tmp_path):
    script = tmp_path / "hang_server.py"
    pidfile = tmp_path / "hang_pid.txt"
    script.write_text(
        "import os, sys, time\n"
        "with open(sys.argv[1], 'w', encoding='utf-8') as fh:\n"
        "    fh.write(str(os.getpid()))\n"
        "for _line in sys.stdin:\n"
        "    pass\n",
        encoding="utf-8",
    )
    try:
        list_tools(sys.executable, [str(script), str(pidfile)], timeout=0.5)
    except ProbeError as exc:
        assert "timed out after 0.5s waiting for initialize" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected ProbeError from hanging server")
    pid = int(pidfile.read_text(encoding="utf-8").strip())
    assert pid > 0
    _assert_process_dead(pid)


def test_jsonrpc_error_and_noise_are_handled(tmp_path):
    script = tmp_path / "noisy_server.py"
    script.write_text(
        "import json, sys\n"
        "print('not json noise', flush=True)\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    if 'id' not in req:\n"
        "        continue\n"
        "    if req.get('method') == 'initialize':\n"
        "        # Emit a notification and a non-JSON line before the response.\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'method': 'notifications/message', "
        "'params': {'data': 'hi'}}), flush=True)\n"
        "        print('more noise', flush=True)\n"
        "        res = {'protocolVersion': '2025-06-18', 'capabilities': {}, "
        "'serverInfo': {'name': 'noisy', 'version': '1'}}\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': req['id'], 'result': res}), flush=True)\n"
        "    else:\n"
        "        err = {'code': -32601, 'message': 'tools/list not supported'}\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': req['id'], 'error': err}), flush=True)\n",
        encoding="utf-8",
    )
    try:
        list_tools(sys.executable, [str(script)], timeout=3.0)
    except ProbeError as exc:
        msg = str(exc)
        assert "tools/list failed" in msg
        assert "tools/list not supported" in msg
    else:  # pragma: no cover
        raise AssertionError("expected ProbeError for JSON-RPC error response")
