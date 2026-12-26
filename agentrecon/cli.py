"""AgentRecon command line interface.

Commands
--------
``agentrecon scan [PATHS...]``
    Load MCP client configuration files, run all static rules, optionally probe
    stdio servers with ``--probe``, render a report and return an exit code.

``agentrecon rules``
    List all rule definitions.

Exit codes for ``scan``: 0 = no finding at/above the ``--fail-on`` threshold,
1 = threshold met, 2 = usage or I/O error. ``--fail-on never`` always exits 0
on a successful scan.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from . import __version__
from .config_loader import load_servers
from .config_rules import evaluate_auto_approve, evaluate_server
from .description_scan import scan_tools
from .models import SEVERITIES, SEVERITY_RANK, Finding, ScanResult, ServerSpec, ToolDef
from .probe import probe_server
from .report import FORMATS, render
from .rules import all_rules
from .scoring import finalize
from .secret_scan import scan_secrets

FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "never")


def _force_ascii_stdout() -> None:
    """Keep console output ASCII-safe on legacy Windows code pages."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(errors="backslashreplace")
            except Exception:
                pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentrecon",
        description=(
            "AgentRecon - local security scanner for AI agents and MCP servers. "
            "Static checks by default; add --probe to launch configured stdio "
            "servers and inspect the tools they expose."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"AgentRecon {__version__}"
    )

    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    scan = sub.add_parser(
        "scan",
        help="scan MCP configuration files (and optionally probe stdio servers)",
        description=(
            "Scan one or more configuration files/directories. With no paths, "
            "the current directory is scanned. User-level MCP configs are "
            "included unless --no-global is given."
        ),
    )
    scan.add_argument(
        "paths",
        nargs="*",
        metavar="PATH",
        help="config file or directory to scan (default: current directory)",
    )
    scan.add_argument(
        "--format",
        choices=FORMATS,
        default="console",
        help="report format (default: console)",
    )
    scan.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="write the report to FILE (UTF-8) instead of stdout",
    )
    scan.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="high",
        help="exit 1 when a finding at or above this severity is present (default: high)",
    )
    scan.add_argument(
        "--probe",
        action="store_true",
        help=(
            "launch each enabled stdio server from the config and list its "
            "tools (only do this for servers you trust to start)"
        ),
    )
    scan.add_argument(
        "--probe-timeout",
        type=float,
        default=5.0,
        metavar="SECONDS",
        help="overall handshake timeout per probed server (default: 5)",
    )
    scan.add_argument(
        "--no-global",
        action="store_true",
        help="do not auto-discover user-level MCP client configs",
    )
    scan.add_argument(
        "--no-color",
        action="store_true",
        help="disable ANSI colors in console output",
    )

    rules = sub.add_parser(
        "rules",
        help="list all detection rules",
        description="Print every rule AgentRecon can report.",
    )
    rules.add_argument(
        "--format",
        choices=("console", "json"),
        default="console",
        help="rule listing format (default: console)",
    )
    return parser


def _rules_console() -> str:
    lines = [f"AgentRecon {__version__} - rules ({len(all_rules())})"]
    for rule in all_rules():
        lines.append("")
        lines.append(
            f"[{rule['severity'].upper()}] {rule['code']}  {rule['title']}  "
            f"({rule['category']})"
        )
        lines.append(f"  {rule['description']}")
        if rule.get("recommendation"):
            lines.append(f"  fix: {rule['recommendation']}")
    return "\n".join(lines) + "\n"


def _run_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        sys.stdout.write(json.dumps(all_rules(), indent=2, ensure_ascii=True) + "\n")
    else:
        sys.stdout.write(_rules_console())
    return 0


def _scan(args: argparse.Namespace) -> int:
    for raw in args.paths:
        if not Path(raw).exists():
            print(f"agentrecon: error: path not found: {raw}", file=sys.stderr)
            return 2
    if args.probe_timeout <= 0:
        print("agentrecon: error: --probe-timeout must be greater than 0", file=sys.stderr)
        return 2

    paths = args.paths or ["."]
    servers, files_scanned, findings = load_servers(
        paths, include_global=not args.no_global
    )

    for server in servers:
        findings.extend(scan_secrets(server))
        findings.extend(evaluate_server(server))

    all_tools: list[ToolDef] = []
    probed: list[str] = []
    if args.probe:
        for server in servers:
            if server.disabled or server.transport != "stdio" or not server.command:
                continue
            tools, probe_findings = probe_server(server, timeout=args.probe_timeout)
            findings.extend(probe_findings)
            all_tools.extend(tools)
            probed.append(server.name)

    findings.extend(scan_tools(all_tools))
    findings.extend(evaluate_auto_approve(servers, all_tools))

    result = ScanResult(
        servers=servers,
        tools=all_tools,
        findings=findings,
        files_scanned=files_scanned,
        probed_servers=probed,
        scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    finalize(result)

    use_color = (
        args.format == "console"
        and not args.output
        and not args.no_color
        and hasattr(sys.stdout, "isatty")
        and sys.stdout.isatty()
    )
    report = render(result, args.format, color=use_color)

    if args.fail_on == "never":
        threshold_rank = None
    else:
        threshold_rank = SEVERITY_RANK[args.fail_on]
    failed = threshold_rank is not None and any(
        SEVERITY_RANK.get(f.severity, 99) <= threshold_rank for f in result.findings
    )
    if args.fail_on == "never":
        verdict = "PASS"
    elif failed:
        verdict = f"FAIL (threshold: {args.fail_on})"
    else:
        verdict = f"PASS (threshold: {args.fail_on})"

    summary_line = (
        f"Score: {result.score}/100 ({result.grade}) | "
        f"findings: {len(result.findings)} | Result: {verdict}"
    )

    if args.output:
        try:
            out_path = Path(args.output)
            if out_path.parent and not out_path.parent.exists():
                out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(report, encoding="utf-8")
        except OSError as exc:
            print(f"agentrecon: error: could not write {args.output}: {exc}", file=sys.stderr)
            return 2
        print(f"Report written to {out_path} ({args.format})")
        print(summary_line)
    elif args.format == "console":
        sys.stdout.write(report)
        sys.stdout.write(f"\n{summary_line}\n")
    else:
        sys.stdout.write(report)
        if not report.endswith("\n"):
            sys.stdout.write("\n")
        print(summary_line, file=sys.stderr)

    return 1 if failed else 0


def main(argv: Sequence[str] | None = None) -> int:
    _force_ascii_stdout()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _scan(args)
    if args.command == "rules":
        return _run_rules(args)
    parser.print_help()
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
