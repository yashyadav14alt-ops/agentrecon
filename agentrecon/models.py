"""Data models shared across AgentRecon."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Ordered from most to least severe. Lower rank index = more severe.
SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {severity: index for index, severity in enumerate(SEVERITIES)}


def _fallback_mask(value: str) -> str:
    if len(value) <= 6:
        return "***"
    return value[:3] + "..." + value[-2:]


@dataclass
class ServerSpec:
    """One MCP server entry from a client configuration file."""

    name: str
    source_file: str = ""
    transport: str = "unknown"  # stdio | http | sse | unknown
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    auto_approve: list[str] = field(default_factory=list)
    disabled: bool = False
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Report-safe dict: secrets in env/headers/args/url are masked."""
        try:
            from .secret_scan import looks_like_secret, mask_secret, redact_text, sanitize_url

            def mask_value(value: str) -> str:
                return mask_secret(value) if looks_like_secret(value) else value

            args = [redact_text(arg) for arg in self.args]
            env = {key: mask_value(value) for key, value in self.env.items()}
            headers = {key: mask_value(value) for key, value in self.headers.items()}
            url = sanitize_url(self.url) if self.url else None
            command = redact_text(self.command) if self.command else self.command
        except Exception:  # pragma: no cover - defensive fallback if secret_scan is unavailable
            args = [_fallback_mask(arg) if len(arg) > 12 else arg for arg in self.args]
            env = {key: _fallback_mask(value) for key, value in self.env.items()}
            headers = {key: _fallback_mask(value) for key, value in self.headers.items()}
            url = self.url
            command = self.command

        return {
            "name": self.name,
            "source_file": self.source_file,
            "transport": self.transport,
            "command": command,
            "args": args,
            "env": env,
            "url": url,
            "headers": headers,
            "auto_approve": list(self.auto_approve),
            "disabled": self.disabled,
        }


@dataclass
class ToolDef:
    """A tool exposed by an MCP server."""

    name: str
    server: str = ""
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    capabilities: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "server": self.server,
            "description": self.description,
            "input_schema": self.input_schema,
            "capabilities": list(self.capabilities),
        }


@dataclass
class Finding:
    """A single security issue discovered by a rule."""

    code: str
    severity: str
    category: str
    title: str
    detail: str
    recommendation: str = ""
    evidence: str = ""
    server: str | None = None
    tool: str | None = None
    file: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "detail": self.detail,
            "evidence": self.evidence,
            "server": self.server,
            "tool": self.tool,
            "file": self.file,
            "recommendation": self.recommendation,
        }


@dataclass
class ScanResult:
    """Everything the scanner found in one run."""

    servers: list[ServerSpec] = field(default_factory=list)
    tools: list[ToolDef] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    files_scanned: list[str] = field(default_factory=list)
    probed_servers: list[str] = field(default_factory=list)
    scanned_at: str | None = None
    score: int = 100
    grade: str = "A"

    def to_dict(self) -> dict[str, Any]:
        by_severity = {severity: 0 for severity in SEVERITIES}
        for finding in self.findings:
            if finding.severity in by_severity:
                by_severity[finding.severity] += 1
        return {
            "schema_version": 1,
            "tool": "agentrecon",
            "scanned_at": self.scanned_at,
            "score": self.score,
            "grade": self.grade,
            "summary": {
                "files": len(self.files_scanned),
                "servers": len(self.servers),
                "tools": len(self.tools),
                "findings": len(self.findings),
                "by_severity": by_severity,
                "probed_servers": list(self.probed_servers),
            },
            "files_scanned": list(self.files_scanned),
            "probed_servers": list(self.probed_servers),
            "servers": [server.to_dict() for server in self.servers],
            "tools": [tool.to_dict() for tool in self.tools],
            "findings": [finding.to_dict() for finding in self.findings],
        }
