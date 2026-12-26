"""Probe configured MCP servers and convert raw tools into ToolDef objects."""

from __future__ import annotations

from .models import Finding, ServerSpec, ToolDef
from .stdio_client import ProbeError, list_tools

_PROBE_RECOMMENDATION = (
    "Check the command works and speaks MCP on stdio; static config checks still apply."
)

RULES: dict[str, dict[str, str]] = {
    "PR001": {
        "code": "PR001",
        "title": "Could not list tools from MCP server",
        "severity": "low",
        "category": "probe",
        "description": (
            "The configured stdio MCP server could not be started, did not complete the "
            "MCP handshake, or exited before returning its tool list."
        ),
        "recommendation": _PROBE_RECOMMENDATION,
    }
}


def probe_server(
    server: ServerSpec, *, timeout: float = 5.0
) -> tuple[list[ToolDef], list[Finding]]:
    """Probe a stdio MCP server and return its tools plus any probe finding."""
    if server.transport != "stdio" or not server.command:
        return [], []

    try:
        raw_tools = list_tools(
            server.command,
            server.args,
            server.env,
            timeout=timeout,
        )
    except ProbeError as exc:
        msg = str(exc)
        return [], [
            Finding(
                code="PR001",
                severity="low",
                category="probe",
                title="Could not list tools from MCP server",
                detail=f"Probing server '{server.name}' failed: {msg}",
                evidence=msg[:140],
                server=server.name,
                file=server.source_file,
                recommendation=_PROBE_RECOMMENDATION,
            )
        ]

    tools: list[ToolDef] = []
    for raw in raw_tools:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name", "")).strip() or "?"
        description = str(raw.get("description") or "")
        schema = raw.get("inputSchema")
        if not isinstance(schema, dict):
            alt = raw.get("input_schema")
            schema = alt if isinstance(alt, dict) else {}
        tools.append(
            ToolDef(
                name=name,
                server=server.name,
                description=description,
                input_schema=schema,
            )
        )
    return tools, []
