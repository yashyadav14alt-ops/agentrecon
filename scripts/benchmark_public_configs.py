#!/usr/bin/env python3
"""Benchmark AgentRecon's static rules against public MCP documentation configs.

Clones a list of popular open-source MCP repositories (shallow, into a temporary
directory), extracts JSON code blocks that look like MCP client configs from
Markdown/JSON files, runs the static-only rules, and prints an aggregate summary.

This script is optional developer tooling, not part of the ``agentrecon`` package:
it needs network access for ``git clone`` and never executes any cloned code.
Probing is intentionally not performed.

Usage:
    python scripts/benchmark_public_configs.py
    python scripts/benchmark_public_configs.py --keep --workdir .benchmark-cache
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agentrecon.config_loader import load_config_file  # noqa: E402
from agentrecon.config_rules import evaluate_auto_approve, evaluate_server  # noqa: E402
from agentrecon.secret_scan import scan_secrets  # noqa: E402

DEFAULT_REPOS = (
    "modelcontextprotocol/servers",
    "github/github-mcp-server",
    "microsoft/playwright-mcp",
    "upstash/context7",
    "mendableai/firecrawl-mcp-server",
    "supabase-community/supabase-mcp",
    "cloudflare/mcp-server-cloudflare",
    "tavily-ai/tavily-mcp",
    "modelcontextprotocol/inspector",
)

_FENCE_RE = re.compile(r"```(?:jsonc?|json5|JSON)?\s*\n(.*?)```", re.S)


def _looks_like_config(data: object) -> bool:
    if not isinstance(data, dict):
        return False
    return any(key in data for key in ("mcpServers", "servers", "mcp"))


def extract_configs(source_dir: Path, out_dir: Path, prefix: str) -> int:
    """Write MCP-like JSON snippets found under *source_dir* into *out_dir*."""
    out_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    for path in sorted(source_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in {".git", "node_modules", "dist", "build"} for part in path.parts):
            continue
        lower = path.name.lower()
        if not lower.endswith((".md", ".mdx", ".json", ".jsonc")):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        candidates: list[str] = []
        if lower.endswith(".json"):
            candidates.append(text)
        else:
            candidates.extend(match.group(1) for match in _FENCE_RE.finditer(text))
        for block in candidates:
            if "mcpServers" not in block and '"servers"' not in block and "mcp.servers" not in block:
                continue
            try:
                data = json.loads(block.strip())
            except ValueError:
                continue
            if not _looks_like_config(data):
                continue
            count += 1
            output = out_dir / f"{prefix}__{count:03d}.json"
            output.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return count


def clone_repo(repo: str, dest: Path) -> bool:
    if dest.exists():
        shutil.rmtree(dest)
    proc = subprocess.run(
        ["git", "clone", "--depth", "1", "--quiet", f"https://github.com/{repo}.git", str(dest)],
        capture_output=True,
        text=True,
        timeout=180,
    )
    if proc.returncode != 0:
        print(f"skip {repo}: clone failed ({proc.stderr.strip()[:120]})", file=sys.stderr)
        return False
    return True


def scan_snippet(path: Path) -> tuple[int, list[tuple[str, str, str, str, str]]]:
    """Return (server_count, [(code, server, severity, detail, evidence), ...])."""
    servers, load_findings = load_config_file(path)
    findings = list(load_findings)
    for server in servers:
        findings.extend(scan_secrets(server))
        findings.extend(evaluate_server(server))
    findings.extend(evaluate_auto_approve(servers, []))
    results = []
    seen = set()
    for finding in findings:
        key = (finding.code, finding.server, finding.tool, finding.evidence)
        if key in seen:
            continue
        seen.add(key)
        results.append(
            (finding.code, finding.server or "-", finding.severity, finding.detail, finding.evidence)
        )
    return len(servers), results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--workdir", help="cache directory for clones (default: a temporary directory)")
    parser.add_argument("--keep", action="store_true", help="keep the clone/extracted cache directory")
    parser.add_argument("--verbose", action="store_true", help="print one line per finding")
    parser.add_argument("--repo", action="append", default=[], help="repo owner/name to benchmark (repeatable)")
    args = parser.parse_args(argv)

    repos = tuple(args.repo) if args.repo else DEFAULT_REPOS
    temp_root = args.workdir is None and not args.keep
    workdir = Path(args.workdir) if args.workdir else Path(tempfile.mkdtemp(prefix="agentrecon-bench-"))
    workdir.mkdir(parents=True, exist_ok=True)
    extracted = workdir / "extracted"
    if extracted.exists():
        shutil.rmtree(extracted)
    extracted.mkdir(parents=True)

    try:
        snippet_count = 0
        server_count = 0
        code_counts: Counter[str] = Counter()
        by_repo: dict[str, Counter[str]] = defaultdict(Counter)
        for repo in repos:
            dest = workdir / repo.split("/")[-1]
            if not clone_repo(repo, dest):
                continue
            before = snippet_count
            snippet_count += extract_configs(dest, extracted, repo.split("/")[-1])
            print(f"cloned {repo}: {snippet_count - before} config snippet(s)")

        details: dict[str, list[str]] = defaultdict(list)
        for path in sorted(extracted.glob("*.json")):
            repo_name = path.stem.split("__")[0]
            parsed_servers, findings = scan_snippet(path)
            server_count += parsed_servers
            for code, server, severity, detail, evidence in findings:
                code_counts[code] += 1
                by_repo[repo_name][code] += 1
                if args.verbose:
                    details[code].append(
                        f"  [{repo_name}/{path.name}] server={server} severity={severity}: {detail} | evidence={evidence}"
                    )

        print()
        print(f"Extracted {snippet_count} config snippet(s) with {server_count} server entrie(s)")
        print(f"Static findings: {sum(code_counts.values())}  " + json.dumps(dict(sorted(code_counts.items()))))
        for repo_name in sorted(by_repo):
            print(f"  {repo_name}: {dict(sorted(by_repo[repo_name].items()))}")
        if args.verbose:
            for code in sorted(details):
                print(f"\n== {code} ==")
                for line in details[code]:
                    print(line)
        return 0
    finally:
        if temp_root:
            shutil.rmtree(workdir, ignore_errors=True)
        elif not args.keep and args.workdir:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
