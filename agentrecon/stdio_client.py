"""Minimal stdlib MCP stdio client for probing configured servers.

Newline-delimited JSON-RPC 2.0 over the child's stdin/stdout. No network calls.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
from collections import deque
from typing import Any, Mapping, Sequence


class ProbeError(Exception):
    """Raised when an MCP stdio server cannot be started or does not answer."""


_EOF = object()
_MAX_PAGES = 20
_MAX_TOOLS = 5000
_STDERR_CHARS = 500


def _fmt_timeout(timeout: float) -> str:
    try:
        return f"{float(timeout):g}"
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return str(timeout)


def _coerce_env(env: Mapping[str, str] | None) -> dict[str, str]:
    merged: dict[str, str] = {}
    for key, value in os.environ.items():
        merged[str(key)] = str(value)
    if env:
        for key, value in env.items():
            merged[str(key)] = str(value)
    return merged


def list_tools(
    command: str,
    args: Sequence[str] = (),
    env: Mapping[str, str] | None = None,
    *,
    timeout: float = 5.0,
    cwd: str | None = None,
) -> list[dict]:
    """Spawn a stdio MCP server, run the handshake, and return raw tool dicts."""
    deadline = time.monotonic() + float(timeout)
    timeout_label = _fmt_timeout(timeout)
    argv = [str(command), *(str(arg) for arg in args)]

    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": _coerce_env(env),
        "cwd": cwd,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "bufsize": 1,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    try:
        proc = subprocess.Popen(argv, **popen_kwargs)
    except OSError as exc:
        raise ProbeError(f"could not start: {exc}") from exc

    lines: "queue.Queue[Any]" = queue.Queue()
    stderr_buf: deque[str] = deque(maxlen=50)
    stderr_lock = threading.Lock()
    next_id = 1

    def _read_stdout() -> None:
        stream = proc.stdout
        if stream is None:
            lines.put(_EOF)
            return
        try:
            for raw_line in stream:
                lines.put(raw_line)
        except Exception:
            pass
        finally:
            lines.put(_EOF)

    def _read_stderr() -> None:
        stream = proc.stderr
        if stream is None:
            return
        try:
            for raw_line in stream:
                with stderr_lock:
                    stderr_buf.append(raw_line)
                    while len(stderr_buf) > 50:
                        stderr_buf.popleft()
        except Exception:
            pass

    def _stderr_tail() -> str:
        with stderr_lock:
            text = "".join(stderr_buf).strip()
        if len(text) > _STDERR_CHARS:
            text = text[-_STDERR_CHARS:]
        return text

    def _exit_error(method: str, rc: int | None) -> ProbeError:
        if rc is None:
            try:
                rc = proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                rc = None
        if stderr_thread is not None:
            stderr_thread.join(timeout=0.3)
        tail = _stderr_tail()
        if rc is not None:
            msg = f"server exited with code {rc} before responding to {method}"
        else:
            msg = f"server closed stdout before responding to {method}"
        if tail:
            msg = f"{msg}: {tail}"
        return ProbeError(msg)

    stdout_thread = threading.Thread(target=_read_stdout, name="agentrecon-mcp-stdout", daemon=True)
    stderr_thread = threading.Thread(target=_read_stderr, name="agentrecon-mcp-stderr", daemon=True)
    stdout_thread.start()
    stderr_thread.start()

    def _write(payload: dict) -> None:
        stream = proc.stdin
        if stream is None:
            raise ProbeError("server stdin is not available")
        try:
            stream.write(json.dumps(payload) + "\n")
            stream.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            raise _exit_error(payload.get("method", "request"), proc.poll()) from exc

    def _request(method: str, params: dict | None = None) -> dict:
        nonlocal next_id
        msg_id = next_id
        next_id += 1
        _write(
            {
                "jsonrpc": "2.0",
                "id": msg_id,
                "method": method,
                "params": params if params is not None else {},
            }
        )

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProbeError(f"timed out after {timeout_label}s waiting for {method}")
            try:
                item = lines.get(timeout=remaining)
            except queue.Empty:
                raise ProbeError(f"timed out after {timeout_label}s waiting for {method}") from None

            if item is _EOF:
                raise _exit_error(method, proc.poll())

            if not isinstance(item, str):
                item = str(item)
            item = item.strip()
            if not item:
                continue
            try:
                message = json.loads(item)
            except ValueError:
                # Non-JSON noise on stdout is skipped.
                continue
            if not isinstance(message, dict):
                continue
            # Skip notifications and responses to other requests.
            if "id" not in message or message.get("id") != msg_id:
                continue
            if "error" in message and message.get("error") is not None:
                error = message.get("error")
                if isinstance(error, dict):
                    err_msg = error.get("message") or json.dumps(error, ensure_ascii=True)
                    err_code = error.get("code")
                    if err_code is not None:
                        err_msg = f"{err_msg} (code {err_code})"
                else:
                    err_msg = str(error)
                raise ProbeError(f"{method} failed: {err_msg}")
            result = message.get("result")
            return result if isinstance(result, dict) else {}

    def _notify(method: str, params: dict | None = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        _write(payload)

    try:
        _request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "agentrecon", "version": "0.1.0"},
            },
        )
        _notify("notifications/initialized")

        collected: list[dict] = []
        cursor: Any = None
        for page in range(_MAX_PAGES):
            params: dict[str, Any] = {"cursor": cursor} if page > 0 and cursor else {}
            result = _request("tools/list", params)
            page_tools = result.get("tools", [])
            if isinstance(page_tools, list):
                for tool in page_tools:
                    collected.append(tool)
                    if len(collected) >= _MAX_TOOLS:
                        break
            if len(collected) >= _MAX_TOOLS:
                break
            next_cursor = result.get("nextCursor")
            if not isinstance(next_cursor, str) or not next_cursor or next_cursor == cursor:
                break
            cursor = next_cursor
        return collected
    finally:
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except Exception:
            pass
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        pass
            else:
                try:
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        stdout_thread.join(timeout=0.5)
        stderr_thread.join(timeout=0.5)
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass
