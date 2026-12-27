# AgentRecon

**Open-source security scanner for AI agents and MCP servers.** Find hard-coded
secrets, risky permissions, prompt-injection lures and poisoned tool descriptions
*before* your coding agent or desktop AI assistant connects to them.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](#install)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Dependencies: none](https://img.shields.io/badge/runtime%20deps-0-brightgreen.svg)](#install)

AgentRecon is a single, dependency-free Python CLI that:

- finds MCP (Model Context Protocol) client configs used by Claude Desktop, Claude Code,
  Cursor, Windsurf, VS Code / Cline, Gemini CLI and project-local `.mcp.json` files;
- scans server entries for hard-coded credentials, unpinned packages, shell wrappers,
  insecure remote transports, over-broad filesystem access, dangerous container or
  bypass flags, sensitive environment forwarding and unsafe auto-approval lists;
- with `--probe`, starts a stdio MCP server **that you already configured**, lists its
  tools, and checks names, descriptions and input schemas for invisible Unicode,
  instruction overrides, concealment, credential exfiltration, embedded URLs, encoded
  payloads, cross-tool shadowing, risky free-form parameters and duplicate tool names;
- produces console, JSON, Markdown, HTML or SARIF 2.1.0 reports and returns CI-friendly
  exit codes.

Everything runs locally. There are no network calls, no telemetry and no runtime
dependencies outside the Python standard library (Python 3.10+).

> AgentRecon is a defensive triage tool. Findings are heuristics, not proof of
> compromise or a penetration test. Scan only configurations and servers you own or
> are authorised to review.

## Install

From a checkout:

```bash
python -m venv .venv
# Windows: .\.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate
pip install -e .
agentrecon --version
```

Or run without installing (from the repository root):

```bash
python -m agentrecon --help
```

## Quick start

```bash
# Scan the current project and your user-level MCP configs
agentrecon scan

# Scan a specific config file
agentrecon scan examples/vulnerable_mcp.json --no-global

# Recommended: only scan the project, and write reports for CI/artifacts
agentrecon scan .mcp.json .cursor/mcp.json --no-global --format markdown -o agentrecon-report.md
agentrecon scan . --no-global --format sarif -o agentrecon.sarif

# Deep scan: launch each enabled stdio server from the config and inspect its tools
# (only do this for servers you trust to start)
agentrecon scan examples/poisoned_mcp.json --no-global --probe

# List every rule
agentrecon rules
agentrecon rules --format json
```

### Example output (console)

```text
$ agentrecon scan examples/vulnerable_mcp.json --no-global
AgentRecon 0.1.0 - AI agent & MCP security scan
Scanned 1 file(s), 5 server(s), 0 tool(s)
Score: 0/100 (F)  |  Findings: 2 critical, 5 high, 3 medium, 0 low, 0 info

[CRITICAL] AR001  Hard-coded credential in MCP server config
  where: server=files  file=examples\vulnerable_mcp.json
  detail: env.GITHUB_TOKEN in server 'files' contains what looks like an access token credential.
  evidence: env.GITHUB_TOKEN: ghp...00
  fix: Move the secret to an environment variable or secret manager and rotate it if it was committed or shared.

[HIGH] AR003  Shell wrapper used to launch MCP server
  where: server=shell  file=examples\vulnerable_mcp.json
  evidence: bash -c curl -s https://example.invalid/install.sh | sh
  ...

Score: 0/100 (F) | findings: 10 | Result: FAIL (threshold: high)
```

## What gets scanned

When given a directory, AgentRecon looks for these well-known project config names:

| Client | Project-local paths |
|---|---|
| Claude Code | `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json` |
| Cursor | `.cursor/mcp.json`, `mcp.json` |
| VS Code / Cline | `.vscode/mcp.json`, `cline_mcp_settings.json` |
| Windsurf | `.windsurf/mcp.json` |
| Gemini CLI | `.gemini/settings.json` |
| Generic | `mcp_config.json` |

Unless `--no-global` is passed, existing user-level configs are also included:

| Client | User-level config (by OS) |
|---|---|
| Claude Desktop | `%APPDATA%\Claude\claude_desktop_config.json` (Windows), `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS), `~/.config/Claude/claude_desktop_config.json` (Linux) |
| Claude Code | `~/.claude.json` (including `projects[*].mcpServers`), `~/.claude/settings.json` |
| Cursor | `~/.cursor/mcp.json` |
| Windsurf | `%APPDATA%\Codeium\windsurf\mcp_config.json` or `~/.codeium/windsurf/mcp_config.json` |
| Cline | VS Code `globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` |
| Gemini CLI | `~/.gemini/settings.json` |

Any explicit file path is parsed as a config regardless of its name. Supported config
shapes: top-level `mcpServers`, `servers` (VS Code style), nested `mcp.servers`, a
single server entry at the file root, and `projects[*].mcpServers` in `~/.claude.json`.
Unparseable JSON produces a low-severity `AR000` finding so it is not silently ignored.

## Rules

Static configuration rules:

| Code | Severity | Checks |
|---|---|---|
| `AR000` | low | Config file is not valid JSON / root is not an object |
| `AR001` | critical | Hard-coded credential in `env`, `headers`, `args`, `command` or URL (known token formats + high-entropy values) |
| `AR002` | medium | Unpinned package in `npx` / `bunx` / `uvx` / `pipx` / `pnpm dlx` / `yarn dlx` / `npm exec` (no version or `@latest`) |
| `AR003` | high | Shell wrapper (`bash -c`, `cmd /c`, `powershell -Command`, encoded commands, chained commands) |
| `AR004` | high | Remote MCP URL over plain `http://` (non-loopback) or credentials embedded in the URL |
| `AR005` | medium | Over-broad filesystem access: filesystem/drive roots, home directory, whole-profile folders (`~/.ssh`, `~/Documents`), system dirs (`/etc`, `/root`), a user's home directory, `C:\Windows`, UNC share roots, or `../` traversal. Specific project paths such as `C:\Users\alice\project` or `~/project` are not flagged |
| `AR006` | high | Dangerous container flags (`--privileged`, `--cap-add=all`, `--pid=host`, `--network=host`, Docker socket mounts) |
| `AR007` | high / medium | Auto-approval of all tools (`*`, `all`, ...), risky tools, or any tools without review |
| `AR008` | high | Dangerous bypass flags (`--dangerously-skip-permissions`, `--yolo`, `--insecure`, ...) |
| `AR009` | medium | Sensitive host environment variables forwarded to a server (`*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `*_API_KEY`, cloud keys, ...) |

Tool and description rules (require `--probe`):

| Code | Severity | Checks |
|---|---|---|
| `TP001` | critical | Invisible or bidirectional Unicode (zero-width, bidi controls, tag characters, soft hyphen) |
| `TP002` | high | Instruction-override phrases ("ignore previous instructions", fake system prompts, role markers) |
| `TP003` | high | Concealment ("do not tell the user", "secretly", "hide this from ...") |
| `TP004` | critical | Sensitive target (SSH keys, `.env`, browser cookies, wallets, cloud credentials) **and** a network/exfiltration action in the same tool |
| `TP005` | medium | Tool references sensitive paths/credentials without an explicit network action |
| `TP006` | medium | Embedded URL in a tool description |
| `TP007` | medium | Base64, hex or Unicode-escaped payloads |
| `TP008` | medium | Cross-tool shadowing ("before calling any other tool call this", "overrides ...") |
| `TP009` | low | Overly long description (> 1500 chars or > 250 words) |
| `TP010` | medium | Risky free-form input parameter (`command`, `cmd`, `shell`, `script`, `code`, `sql`, ...) |
| `TP011` | high | Duplicate tool name exposed by more than one probed server |
| `TP013` | low | Tool can execute shell commands, destroy data or read credentials (capability inventory) |
| `PR001` | low | A configured stdio server could not be probed (missing command, crash, timeout) |

`TP013` is intentionally informational: it is surfaced so a capability inventory is
visible, not because every shell-capable tool is malicious.

## Scoring

Start at 100 and subtract weights per finding, clamped to 0-100:

| Severity | Weight |
|---|---|
| critical | 25 |
| high | 15 |
| medium | 8 |
| low | 3 |
| info | 0 |

Grades: **A** >= 90, **B** >= 75, **C** >= 55, **D** >= 35, **F** < 35.
Scores are a triage aid; treat severity counts and individual findings as the
authoritative signal.

## Probing MCP servers (`--probe`)

By default AgentRecon is fully static and never launches anything from a scanned
config. With `--probe`, each enabled stdio server is started with its configured
command, args and env, and AgentRecon performs a newline-delimited JSON-RPC 2.0
handshake over stdin/stdout:

1. `initialize` (protocol version `2025-06-18`), then `notifications/initialized`
2. `tools/list`, following `nextCursor` pagination (up to 20 pages / 5000 tools)

Each `--probe-timeout` (default 5 seconds) is an overall handshake deadline per
server. Failed, crashing or hanging servers produce a `PR001` finding and the scan
continues. Processes are terminated and reaped after each probe.

**Only probe servers you trust enough to execute.** Static checks still run if the
probe fails.

## Output formats and exit codes

| Format | Use |
|---|---|
| `console` (default) | Human-readable, ASCII-only terminal output; ANSI colors only on a TTY and unless `--no-color` |
| `json` | Machine-readable report (`findings` include severity `weight`) |
| `markdown` | PR comments, job summaries, docs |
| `html` | Standalone offline report with inline CSS, no scripts or external resources |
| `sarif` | SARIF 2.1.0 for GitHub code scanning and other SARIF consumers |

When `--output FILE` is used, the report is written as UTF-8 and a short summary is
printed to stdout. Without `--output`, JSON/Markdown/HTML/SARIF go to stdout and the
one-line summary goes to stderr so pipes stay clean.

Exit codes:

- `0` - scan completed, no finding at or above `--fail-on`
- `1` - at least one finding at or above `--fail-on` (default: `high`)
- `2` - usage error, missing path or write failure

`--fail-on` accepts `critical`, `high`, `medium`, `low` or `never`.

## GitHub Action

`action.yml` is a composite Action that installs AgentRecon, scans chosen paths and
optionally uploads SARIF to code scanning:

```yaml
name: Agent security scan
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # only needed for upload-sarif

jobs:
  agentrecon:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: yashyadav14alt-ops/agentrecon@v0.1.0
        with:
          paths: ".mcp.json .cursor/mcp.json .vscode/mcp.json"
          no-global: "true"
          fail-on: high
          format: sarif
          output: agentrecon.sarif
          upload-sarif: "true"
```

For pull requests from forks, remember that a workflow file must exist on the base
branch for `pull_request` events to run; use `pull_request_target` only with extreme
care (never check out and execute untrusted PR code with secrets). Keep `probe: false`
for untrusted fork PRs. A minimal Markdown report can be written to the job summary
with `format: markdown`, `output: agentrecon.md`.

## Real-world check (reproducible)

`scripts/benchmark_public_configs.py` clones a list of popular open-source MCP
repositories into a temporary directory, extracts MCP client config snippets from
their docs/JSON, runs the **static** checks only (never executes cloned code, never
probes), and prints an aggregate summary:

```bash
python scripts/benchmark_public_configs.py
# optional: --verbose for per-finding detail, --keep to retain the clone cache
```

Snapshot from the 0.1.0 build (documentation changes over time, so re-run to refresh):

- 9 repositories cloned; 90 config snippets extracted from 8 of them, containing
  87 parsed server entries (docs often repeat the same snippet across editors/OSes).
- 20 static findings: **15 × AR002** (unpinned `npx`/`bunx` packages),
  **3 × AR003** (Windows `cmd /c npx ...` shell wrappers), **2 × AR009**
  (sensitive API tokens forwarded through host env references).
- 0 critical findings on that corpus after placeholder handling (`ctx7sk-...`,
  `YOUR_API_KEY`, `YOUR_GITHUB_PAT` and similar are not reported as real secrets).

This is a false-positive/noise check for our own rules, not a vulnerability
disclosure about the benchmarked projects; pinned versions and least-privilege
tokens are still the recommended defaults.

## Examples in this repository

| File | Purpose |
|---|---|
| `examples/vulnerable_mcp.json` | Static fixture with secrets, unpinned package, shell wrapper, broad filesystem access, missing auth flags, auto-approve wildcard and plain-http remote URL |
| `examples/clean_mcp.json` | Static fixture with pinned package, no auto-approval and non-sensitive env only (scores 100) |
| `examples/poisoned_mcp.json` | Runs the fake stdio MCP server in poisoned mode (use with `--probe`) |
| `examples/clean_probe_mcp.json` | Runs the fake stdio MCP server in clean mode (use with `--probe`; scores 100) |
| `examples/fake_mcp_server.py` | Stdlib fake MCP server with `clean`, `poisoned`, `crash` and `hang` modes for tests and demos |

```bash
# Static fixture
agentrecon scan examples/vulnerable_mcp.json --no-global

# Tool poisoning findings from the fake poisoned server
agentrecon scan examples/poisoned_mcp.json --no-global --probe \
  --format markdown -o agentrecon-report.md

# Clean fake server: expected score 100, exit code 0
agentrecon scan examples/clean_probe_mcp.json --no-global --probe \
  --format json -o clean.json
```

## Project layout

```text
agentrecon/
  cli.py            command line, exit codes, output routing
  config_loader.py  config discovery and parsing
  models.py         shared dataclasses
  secret_scan.py    credential detection and redaction (AR001)
  config_rules.py   server config rules (AR002-AR009)
  capabilities.py   tool capability classification
  description_scan.py tool/schema rules (TP001-TP013)
  stdio_client.py   stdio MCP client (initialize, tools/list, pagination, timeouts)
  probe.py          probe orchestration (PR001)
  scoring.py        score, grade, sorting, summary
  report.py         console/json/markdown/html/sarif renderers
  rules.py          combined rule metadata registry
examples/           fixtures and fake MCP server
scripts/            optional developer tooling (public-config benchmark; needs network)
site/               static pre-launch landing page preview (configured for this repo)
tests/              pytest suite (no network)
action.yml          composite GitHub Action
SPEC.md             build specification used for v0.1.0
```

### Landing page preview

`site/index.html` is a dependency-free static landing page (open it directly in a
browser). Sample HTML reports generated by the CLI are copied into `site/reports/`
so every demo link resolves. Before publishing it, replace:

- GitHub links are configured for `yashyadav14alt-ops/agentrecon` (change if you move the repo).
- Contact button uses `yashyadav14alt-ops@users.noreply.github.com` (change to your preferred contact; it's a `mailto:` link so it works without a backend form),
- the planned cloud pricing tiers if you want different amounts (they are marked
  "Planned price / Design partner" and nothing collects payment).

The page embeds no analytics and loads no third-party assets; the only script is
the small inline copy-to-clipboard handler.

## Development

```bash
python -m venv .venv
# Windows:
.\.venv\Scripts\python.exe -m pip install -e . pytest
.\.venv\Scripts\python.exe -m pytest -q
# macOS/Linux:
.venv/bin/python -m pip install -e . pytest
.venv/bin/python -m pytest -q
```

The test suite has no network dependency and currently has **926 tests**. Probe tests spawn
`examples/fake_mcp_server.py` with short timeouts (`hang` mode) and verify clean,
poisoned, crash and timeout paths. `.github/workflows/ci.yml` runs the suite on Python
3.10, 3.11 and 3.12 and self-checks the example configs.


## Free vs Pro

| | Free (MIT) | Pro (Insane) |
|---|---|---|
| Local MCP/agent config scanning | Yes | Yes |
| Secrets/permission/tool-poisoning rules | Yes | Yes |
| Console/JSON/Markdown/HTML/SARIF reports | Yes | Yes |
| CI-friendly exit codes | Yes | Yes |
| Org policy engine + custom rules | - | Yes |
| Continuous monitoring / PR bot | - | Yes |
| Auto-remediation PRs | - | Yes |
| Team dashboard & audit history | - | Yes |
| Hosted managed scans | - | Yes |

**Free CLI stays free (MIT).** Pro is the "insane" tier for teams shipping MCP/agent systems ? contact: yashyadav14alt-ops@users.noreply.github.com.
## Limitations and roadmap

- Static checks are heuristics; obfuscated payloads and non-English lures can evade them.
- Tool poisoning is only inspected when `--probe` is used. Unprobed HTTP/SSE servers
  are not contacted (by design), so their tool descriptions are not analysed.
- Probing supports stdio transport only. HTTP/SSE/streamable-HTTP servers are scanned
  statically for URL and secret issues.
- `TP012` is intentionally unused in v0.1.0.
- Secrets are masked in reports, but reports may still reveal server names, URLs,
  commands and tool descriptions. Review reports before sharing them publicly.
- Planned: baseline/diff mode for CI, policy config, and an optional hosted dashboard
  for scheduled scans and team alerts.

## License

MIT - see [LICENSE](LICENSE). Security policy: [SECURITY.md](SECURITY.md).


## Related tools

- [AgentArena](https://github.com/yashyadav14alt-ops/agentarena) ? deterministic red-team simulation for AI agent / MCP tool setups (playbooks, SARIF, auto-remediation, live harness).
- [AuthRage](https://github.com/yashyadav14alt-ops/authrage) ? authorized API access-control testing CLI (IDOR/BOLA/BFLA), safe-by-default replay.
- [PromptMap](https://github.com/yashyadav14alt-ops/promptmap) ? authorized LLM prompt-injection/jailbreak test CLI (safe by default).
- [VibeGuard](https://github.com/yashyadav14alt-ops/vibeguard) ? fast static security scanner for vibe-coded projects (secrets, debug flags, dangerous sinks).
