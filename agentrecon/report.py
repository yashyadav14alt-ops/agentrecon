"""Report renderers for AgentRecon scan results."""

from __future__ import annotations

import html
import json
import re
from typing import Any

from . import __version__
from .models import SEVERITIES, Finding, ScanResult
from .scoring import SEVERITY_WEIGHTS

FORMATS = ("console", "json", "markdown", "html", "sarif")

_ANSI_RESET = "\x1b[0m"
_ANSI_COLORS = {
    "critical": "\x1b[1;31m",
    "high": "\x1b[31m",
    "medium": "\x1b[33m",
    "low": "\x1b[36m",
    "info": "\x1b[2m",
}


def _severity(finding: Finding) -> str:
    return str(finding.severity or "").strip().lower()


def _severity_counts(result: ScanResult) -> dict[str, int]:
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in result.findings:
        severity = _severity(finding)
        if severity in counts:
            counts[severity] += 1
    return counts


_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean(text: Any) -> str:
    """Neutralise C0 control characters (ESC, BEL, ...) in untrusted console text.

    Intended ANSI colors are added only after this cleaning step, so terminal
    escape sequences coming from config files or MCP tool metadata are shown
    as ``<U+001B>`` instead of being executed by the terminal.
    """
    return _CONTROL_RE.sub(lambda match: f"<U+{ord(match.group(0)):04X}>", str(text))


def _ascii(text: str) -> str:
    """Make text safe for ASCII-only console output."""
    return text.encode("ascii", "backslashreplace").decode("ascii")


def _colorize_severity(label: str, severity: str) -> str:
    color = _ANSI_COLORS.get(severity)
    if not color:
        return label
    return f"{color}{label}{_ANSI_RESET}"


# ---------------------------------------------------------------------------
# console
# ---------------------------------------------------------------------------


def _render_console(result: ScanResult, *, color: bool = False) -> str:
    counts = _severity_counts(result)
    lines: list[str] = []
    lines.append(f"AgentRecon {__version__} - AI agent & MCP security scan")

    files = len(result.files_scanned)
    servers = len(result.servers)
    tools = len(result.tools)
    summary = f"Scanned {files} file(s), {servers} server(s), {tools} tool(s)"
    probed = [_clean(name) for name in (result.probed_servers or [])]
    if probed:
        summary += "  |  probed: " + ", ".join(probed)
    lines.append(summary)

    count_text = ", ".join(f"{counts[sev]} {sev}" for sev in SEVERITIES)
    lines.append(f"Score: {result.score}/100 ({result.grade})  |  Findings: {count_text}")
    lines.append("")

    if not result.findings:
        lines.append("No findings.")
    else:
        for finding in result.findings:
            severity = _severity(finding)
            label = f"[{_clean(severity.upper())}]"
            if color:
                label = _colorize_severity(label, severity)
            title = _clean(finding.title or finding.code or "Finding")
            lines.append(f"{label} {_clean(finding.code)}  {title}")

            where_parts: list[str] = []
            if finding.server:
                where_parts.append(f"server={_clean(finding.server)}")
            if finding.tool:
                where_parts.append(f"tool={_clean(finding.tool)}")
            if finding.file:
                where_parts.append(f"file={_clean(finding.file)}")
            if where_parts:
                lines.append("  where: " + "  ".join(where_parts))
            if finding.detail:
                lines.append(f"  detail: {_clean(finding.detail)}")
            if finding.evidence:
                lines.append(f"  evidence: {_clean(finding.evidence)}")
            if finding.recommendation:
                lines.append(f"  fix: {_clean(finding.recommendation)}")
            lines.append("")

    if result.tools:
        lines.append("Tools:")
        for tool in result.tools:
            caps = ", ".join(_clean(cap) for cap in tool.capabilities) if tool.capabilities else "-"
            lines.append(
                f"  {_clean(tool.name)} [{_clean(tool.server or '-')}]  capabilities: {caps}"
            )
        lines.append("")

    # Trim trailing blank line but keep a single trailing newline.
    text = "\n".join(lines).rstrip("\n") + "\n"
    return _ascii(text)


# ---------------------------------------------------------------------------
# json
# ---------------------------------------------------------------------------


def _render_json(result: ScanResult) -> str:
    data: dict[str, Any] = result.to_dict()
    weighted_findings: list[dict[str, Any]] = []
    for raw in data.get("findings", []):
        finding_dict = dict(raw)
        severity = str(finding_dict.get("severity") or "").strip().lower()
        finding_dict["weight"] = SEVERITY_WEIGHTS.get(severity, 0)
        weighted_findings.append(finding_dict)
    data["findings"] = weighted_findings
    return json.dumps(data, indent=2, ensure_ascii=True)


# ---------------------------------------------------------------------------
# markdown
# ---------------------------------------------------------------------------


def _md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    return text.replace("|", "\\|")


def _md_code(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    if not text:
        return "``"
    fence = "`"
    while fence in text:
        fence += "`"
    if text.startswith("`") or text.endswith("`"):
        return f"{fence} {text} {fence}"
    return f"{fence}{text}{fence}"


def _render_markdown(result: ScanResult) -> str:
    counts = _severity_counts(result)
    lines: list[str] = []
    lines.append(f"# AgentRecon Security Report ({_md_cell(__version__)})")
    lines.append("")

    files = len(result.files_scanned)
    servers = len(result.servers)
    tools = len(result.tools)
    summary = f"Scanned {files} file(s), {servers} server(s), {tools} tool(s)"
    probed = [str(name) for name in (result.probed_servers or [])]
    if probed:
        summary += " (probed: " + ", ".join(probed) + ")"
    lines.append(summary)
    lines.append("")
    lines.append(f"**Score:** {result.score}/100 ({result.grade})")
    lines.append("")

    lines.append("## Severity summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---:|")
    for severity in SEVERITIES:
        lines.append(f"| {severity} | {counts[severity]} |")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not result.findings:
        lines.append("No findings.")
        lines.append("")
    else:
        for severity in SEVERITIES:
            group = [f for f in result.findings if _severity(f) == severity]
            if not group:
                continue
            lines.append(f"### {severity.upper()} ({len(group)})")
            lines.append("")
            for finding in group:
                title = finding.title or finding.code or "Finding"
                lines.append(f"#### {finding.code} - {title}")
                lines.append("")
                lines.append(f"- **Code:** {_md_code(finding.code)}")
                lines.append(f"- **Title:** {title}")
                lines.append(f"- **Server:** {_md_code(finding.server or '-')}")
                lines.append(f"- **Tool:** {_md_code(finding.tool or '-')}")
                lines.append(f"- **File:** {_md_code(finding.file or '-')}")
                if finding.detail:
                    lines.append(f"- **Detail:** {finding.detail}")
                if finding.evidence:
                    lines.append(f"- **Evidence:** {_md_code(finding.evidence)}")
                if finding.recommendation:
                    lines.append(f"- **Fix:** {finding.recommendation}")
                lines.append("")

    lines.append("## Servers")
    lines.append("")
    if not result.servers:
        lines.append("No servers discovered.")
        lines.append("")
    else:
        lines.append("| Name | Transport | Source | Auto-approve |")
        lines.append("|---|---|---|---:|")
        for server in result.servers:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _md_cell(server.name),
                        _md_cell(server.transport),
                        _md_cell(server.source_file or "-"),
                        str(len(server.auto_approve)),
                    ]
                )
                + " |"
            )
        lines.append("")

    if result.tools:
        lines.append("## Tools")
        lines.append("")
        lines.append("| Name | Server | Capabilities |")
        lines.append("|---|---|---|")
        for tool in result.tools:
            caps = ", ".join(tool.capabilities) if tool.capabilities else "-"
            lines.append(
                "| "
                + " | ".join(
                    [
                        _md_cell(tool.name),
                        _md_cell(tool.server or "-"),
                        _md_cell(caps),
                    ]
                )
                + " |"
            )
        lines.append("")

    return "\n".join(lines).rstrip("\n") + "\n"


# ---------------------------------------------------------------------------
# html
# ---------------------------------------------------------------------------

_HTML_STYLE = """
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body {
  margin: 0; padding: 24px;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  background: #f5f7fa; color: #1f2933; line-height: 1.5;
}
main { max-width: 980px; margin: 0 auto; }
header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 16px; }
h1 { font-size: 1.5rem; margin: 0; }
h2 { font-size: 1.15rem; margin: 28px 0 10px; }
.meta { color: #52606d; font-size: 0.9rem; margin: 6px 0 18px; }
.badge {
  display: inline-block; padding: 10px 18px; border-radius: 10px;
  font-size: 1.4rem; font-weight: 700; color: #fff; background: #334e68;
}
.badge.grade-A { background: #1b7f4b; }
.badge.grade-B { background: #2f8f4e; }
.badge.grade-C { background: #b7791f; }
.badge.grade-D { background: #c05621; }
.badge.grade-F { background: #c53030; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; }
.card {
  background: #fff; border-radius: 8px; padding: 12px 14px;
  border-left: 4px solid #9aa5b1; box-shadow: 0 1px 2px rgba(0,0,0,0.06);
}
.card.critical { border-left-color: #c53030; }
.card.high { border-left-color: #dd6b20; }
.card.medium { border-left-color: #b7791f; }
.card.low { border-left-color: #2b6cb0; }
.card.info { border-left-color: #718096; }
.card .count { font-size: 1.6rem; font-weight: 700; }
.card .label { text-transform: uppercase; font-size: 0.78rem; letter-spacing: 0.04em; color: #52606d; }
.finding {
  background: #fff; border-radius: 8px; padding: 14px 16px; margin-bottom: 12px;
  border-left: 5px solid #9aa5b1; box-shadow: 0 1px 2px rgba(0,0,0,0.06);
}
.finding.critical { border-left-color: #c53030; }
.finding.high { border-left-color: #dd6b20; }
.finding.medium { border-left-color: #b7791f; }
.finding.low { border-left-color: #2b6cb0; }
.finding.info { border-left-color: #718096; }
.finding h3 { margin: 0 0 8px; font-size: 1.02rem; }
.sev {
  display: inline-block; padding: 1px 7px; border-radius: 4px; color: #fff;
  background: #718096; font-size: 0.75rem; font-weight: 700; letter-spacing: 0.04em;
  margin-right: 6px; vertical-align: middle;
}
.sev.critical { background: #c53030; }
.sev.high { background: #dd6b20; }
.sev.medium { background: #b7791f; }
.sev.low { background: #2b6cb0; }
.sev.info { background: #718096; }
dl { display: grid; grid-template-columns: 110px 1fr; gap: 4px 10px; margin: 0; }
dt { font-weight: 600; color: #52606d; }
dd { margin: 0; overflow-wrap: anywhere; }
code {
  background: #eef2f7; padding: 1px 5px; border-radius: 4px;
  font-family: Consolas, "Courier New", monospace; font-size: 0.9em;
}
table { border-collapse: collapse; width: 100%; background: #fff; border-radius: 8px; overflow: hidden; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e4e7eb; vertical-align: top; }
th { background: #eef2f7; font-size: 0.85rem; }
tr:last-child td { border-bottom: none; }
.muted { color: #52606d; }
@media (prefers-color-scheme: dark) {
  body { background: #111827; color: #e5e7eb; }
  .meta, .card .label, dt, .muted { color: #9ca3af; }
  .card, .finding, table { background: #1f2937; }
  th { background: #374151; }
  th, td { border-bottom-color: #374151; }
  code { background: #374151; }
}
""".strip()


def _esc(value: Any) -> str:
    text = "" if value is None else str(value)
    return html.escape(text, quote=True)


def _render_html(result: ScanResult) -> str:
    counts = _severity_counts(result)
    files = len(result.files_scanned)
    servers = len(result.servers)
    tools = len(result.tools)
    probed = ", ".join(str(name) for name in (result.probed_servers or []))
    grade = str(result.grade or "")
    grade_class = f"grade-{grade}" if grade in {"A", "B", "C", "D", "F"} else "grade-F"

    meta = f"Scanned {files} file(s), {servers} server(s), {tools} tool(s)"
    if probed:
        meta += f" | probed: {probed}"

    parts: list[str] = []
    parts.append("<!doctype html>")
    parts.append('<html lang="en">')
    parts.append("<head>")
    parts.append('<meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    parts.append(f"<title>AgentRecon Security Report {_esc(__version__)}</title>")
    parts.append(f"<style>{_HTML_STYLE}</style>")
    parts.append("</head>")
    parts.append("<body>")
    parts.append("<main>")
    parts.append("<header>")
    parts.append("<div>")
    parts.append(f"<h1>AgentRecon Security Report</h1>")
    parts.append(f'<p class="meta">{_esc(meta)}</p>')
    parts.append("</div>")
    parts.append(
        f'<div class="badge {grade_class}">{_esc(result.score)}/100 ({_esc(grade)})</div>'
    )
    parts.append("</header>")

    parts.append('<section aria-label="Severity counts">')
    parts.append('<div class="cards">')
    for severity in SEVERITIES:
        parts.append(
            f'<div class="card {severity}"><div class="count">{counts[severity]}</div>'
            f'<div class="label">{_esc(severity)}</div></div>'
        )
    parts.append("</div>")
    parts.append("</section>")

    parts.append("<h2>Findings</h2>")
    if not result.findings:
        parts.append('<p class="muted">No findings.</p>')
    else:
        for finding in result.findings:
            severity = _severity(finding)
            sev_class = severity if severity in SEVERITIES else "info"
            title = finding.title or finding.code or "Finding"
            rows: list[str] = []
            rows.append(("Code", f"<code>{_esc(finding.code)}</code>"))
            rows.append(("Server", _esc(finding.server or "-")))
            rows.append(("Tool", _esc(finding.tool or "-")))
            rows.append(("File", f"<code>{_esc(finding.file or '-')}</code>"))
            if finding.detail:
                rows.append(("Detail", _esc(finding.detail)))
            if finding.evidence:
                rows.append(("Evidence", f"<code>{_esc(finding.evidence)}</code>"))
            if finding.recommendation:
                rows.append(("Fix", _esc(finding.recommendation)))
            parts.append(f'<article class="finding {sev_class}">')
            parts.append(
                f'<h3><span class="sev {sev_class}">{_esc(severity.upper() or "INFO")}</span>'
                f"{_esc(finding.code)} - {_esc(title)}</h3>"
            )
            parts.append("<dl>")
            for label, value in rows:
                parts.append(f"<dt>{_esc(label)}</dt><dd>{value}</dd>")
            parts.append("</dl>")
            parts.append("</article>")

    parts.append("<h2>Servers</h2>")
    if not result.servers:
        parts.append('<p class="muted">No servers discovered.</p>')
    else:
        parts.append("<table>")
        parts.append(
            "<thead><tr><th>Name</th><th>Transport</th><th>Source</th>"
            "<th>Auto-approve</th></tr></thead>"
        )
        parts.append("<tbody>")
        for server in result.servers:
            parts.append(
                f"<tr><td>{_esc(server.name)}</td><td>{_esc(server.transport)}</td>"
                f"<td><code>{_esc(server.source_file or '-')}</code></td>"
                f"<td>{len(server.auto_approve)}</td></tr>"
            )
        parts.append("</tbody>")
        parts.append("</table>")

    if result.tools:
        parts.append("<h2>Tools</h2>")
        parts.append("<table>")
        parts.append(
            "<thead><tr><th>Name</th><th>Server</th><th>Capabilities</th></tr></thead>"
        )
        parts.append("<tbody>")
        for tool in result.tools:
            caps = ", ".join(tool.capabilities) if tool.capabilities else "-"
            parts.append(
                f"<tr><td><code>{_esc(tool.name)}</code></td>"
                f"<td>{_esc(tool.server or '-')}</td><td>{_esc(caps)}</td></tr>"
            )
        parts.append("</tbody>")
        parts.append("</table>")

    parts.append("</main>")
    parts.append("</body>")
    parts.append("</html>")
    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------------------
# sarif
# ---------------------------------------------------------------------------

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_INFO_URI = "https://github.com/agentrecon/agentrecon"


def _sarif_level(severity: str) -> str:
    if severity in ("critical", "high"):
        return "error"
    if severity == "medium":
        return "warning"
    if severity in ("low", "info"):
        return "note"
    return "note"


def _render_sarif(result: ScanResult) -> str:
    rules: list[dict[str, Any]] = []
    seen_codes: set[str] = set()
    results: list[dict[str, Any]] = []

    for finding in result.findings:
        severity = _severity(finding)
        level = _sarif_level(severity)
        code = finding.code or "AR000"
        title = finding.title or code
        detail = finding.detail or title
        recommendation = finding.recommendation or title

        if code not in seen_codes:
            seen_codes.add(code)
            rules.append(
                {
                    "id": code,
                    "name": code,
                    "shortDescription": {"text": title},
                    "fullDescription": {"text": detail},
                    "help": {"text": recommendation},
                    "properties": {
                        "tags": [finding.category or "security", "security"]
                    },
                    "defaultConfiguration": {"level": level},
                }
            )

        results.append(
            {
                "ruleId": code,
                "level": level,
                "message": {"text": f"{title}: {detail}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file or "."}
                        }
                    }
                ],
                "properties": {
                    "server": finding.server,
                    "tool": finding.tool,
                    "evidence": finding.evidence,
                },
            }
        )

    sarif: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentRecon",
                        "version": __version__,
                        "informationUri": _SARIF_INFO_URI,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=True)


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------


def render(result: ScanResult, fmt: str = "console", *, color: bool = False) -> str:
    """Render a ScanResult in the requested output format."""
    normalized = str(fmt or "").strip().lower()
    if normalized == "console":
        return _render_console(result, color=color)
    if normalized == "json":
        return _render_json(result)
    if normalized == "markdown":
        return _render_markdown(result)
    if normalized == "html":
        return _render_html(result)
    if normalized == "sarif":
        return _render_sarif(result)
    raise ValueError(
        f"unknown report format {fmt!r}; expected one of: {', '.join(FORMATS)}"
    )
