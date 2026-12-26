# AgentRecon - build specification (v0.1.0)

AgentRecon is an open-source **security scanner for AI agents and MCP (Model Context Protocol) servers**.
It statically audits local MCP / agent configurations and, when explicitly asked (`--probe`), spawns
configured stdio MCP servers to list their tools and analyses tool names, descriptions and input
schemas for prompt-injection / tool-poisoning / data-exfiltration patterns.

- Pure Python standard library (no runtime dependencies). Python >= 3.10.
- Package: `agentrecon/` at repo root. CLI entry point: `agentrecon = agentrecon.cli:main`.
- Console output must be **ASCII only** (Windows cp1252 safe). HTML/markdown are UTF-8.
- No network calls anywhere in the core. Probing only runs a server the user already configured,
  and only with `--probe`.

## Module ownership (do not edit files outside your list)

| Owner | Files |
|---|---|
| lead | `pyproject.toml`, `agentrecon/__init__.py`, `agentrecon/models.py`, `agentrecon/rules.py`, `agentrecon/cli.py`, `agentrecon/__main__.py`, `examples/*.json`, `README.md`, `action.yml`, `tests/test_cli.py`, `tests/test_e2e.py` |
| config agent | `agentrecon/config_loader.py`, `tests/test_config_loader.py` |
| config-rules agent | `agentrecon/secret_scan.py`, `agentrecon/config_rules.py`, `tests/test_secret_scan.py`, `tests/test_config_rules.py` |
| tool-rules agent | `agentrecon/capabilities.py`, `agentrecon/description_scan.py`, `tests/test_capabilities.py`, `tests/test_description_scan.py` |
| probe agent | `agentrecon/stdio_client.py`, `agentrecon/probe.py`, `tests/test_stdio_probe.py`, `examples/fake_mcp_server.py` |
| report agent | `agentrecon/scoring.py`, `agentrecon/report.py`, `tests/test_scoring.py`, `tests/test_report.py` |

Read `agentrecon/models.py` first: `ServerSpec`, `ToolDef`, `Finding`, `ScanResult`, `SEVERITIES`,
`SEVERITY_RANK` are defined there and are the only shared data shapes. Do not modify them.
Each rule module exports `RULES: dict[str, dict[str, str]]` keyed by rule code, each value with
keys `code`, `title`, `severity`, `category`, `description`, `recommendation`.

## 1. `config_loader.py` (config agent)

Public API:
```python
def discover_config_files(paths: Sequence[str | Path] | None = None, *, include_global: bool = True) -> list[Path]
def load_config_file(path: str | Path) -> tuple[list[ServerSpec], list[Finding]]
def load_servers(paths: Sequence[str | Path] | None = None, *, include_global: bool = True) -> tuple[list[ServerSpec], list[str], list[Finding]]
```
- `discover_config_files`: for each `path` in `paths` (default `["."]`): if file -> include it
  (any filename; try to parse as config); if dir -> look for well-known project configs in it:
  `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/settings.json`,
  `.claude/settings.local.json`, `claude_desktop_config.json`, `cline_mcp_settings.json`,
  `mcp_config.json`, `.windsurf/mcp.json`, `gemini/settings.json` (under `.gemini/`).
  If `include_global`: add existing well-known user config files for the current OS:
  - Claude Desktop: `%APPDATA%/Claude/claude_desktop_config.json` (win), `~/Library/Application Support/Claude/claude_desktop_config.json` (mac), `~/.config/Claude/claude_desktop_config.json` (linux)
  - Cursor: `~/.cursor/mcp.json`
  - Claude Code: `~/.claude.json`, `~/.claude/settings.json`
  - Windsurf: `~/.codeium/windsurf/mcp_config.json` (win: `%APPDATA%/Codeium/windsurf/mcp_config.json` or `~/.codeium/...`)
  - Cline: VS Code `globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` (win: `%APPDATA%/Code/User/globalStorage/...`, mac: `~/Library/Application Support/Code/User/globalStorage/...`, linux: `~/.config/Code/User/globalStorage/...`)
  - Gemini CLI: `~/.gemini/settings.json`
  Deduplicate while preserving order (compare resolved paths). Return only existing files. Never raise
  for unreadable/missing global paths.
- `load_config_file`: parse JSON. Accept config shapes: top-level `mcpServers` (dict), `servers`
  (dict; VS Code style), `mcp.servers` (nested), or the file itself being a single server entry
  (`command`/`url` at top level -> name = file stem). For `~/.claude.json`-style files that also
  contain `projects` (dict of path -> object with `mcpServers`), scan `mcpServers` at top level AND
  every `projects[*].mcpServers` (prefix server names like `"<project-dir>:<name>"`? keep plain name
  but set `source_file` to the config path). Also accept `"experimental"`? No.
  Each entry -> `ServerSpec`:
  - `name`: dict key; `source_file`: str(path)
  - `transport`: explicit `type`/`transport` if in {"stdio","http","sse","streamable-http","streamableHttp"} -> normalise ("streamable-http" -> "http"); else "stdio" if `command` else "http" if `url` else "unknown"
  - `command`: str or None (strip); `args`: list[str] (coerce each to str); `env`: dict[str,str] (coerce values to str)
  - `url`: str or None; `headers`: dict[str,str] (only when url set)
  - `auto_approve`: list[str] from first present of keys `autoApprove`, `auto_approve`, `alwaysAllow`, `allow` (list of str; non-list -> [])
  - `disabled`: bool from `disabled` or `enabled` is False or `enabled` false-ish? Use `disabled` truthy OR `enabled` is False
  - `raw`: the original entry dict
  Invalid JSON -> one `Finding(code="AR000", severity="low", category="config", title="Config file could not be parsed", detail=..., evidence=short error, file=str(path), recommendation="Fix the JSON syntax; use a JSON linter.")`, return `([], [finding])`. Empty/non-dict entry names skipped. JSON root not a dict -> AR000.
  Duplicate names across files are allowed (kept).
- `load_servers`: discover + load each; collect servers, `files_scanned` (existing discovered files, str), and findings (parse errors).
- `RULES` can be empty dict `{}`; AR000 is documented in comments.

## 2. `secret_scan.py` (config-rules agent)

```python
def looks_like_secret(value: str) -> bool
def mask_secret(value: str) -> str     # e.g. "ghp_1...yz" / "***" for short; never full value
def redact_text(text: str) -> str      # replace recognised secrets + key=value pairs in a string
def sanitize_url(url: str) -> str      # strip userinfo, mask sensitive query param values
def scan_secrets(server: ServerSpec) -> list[Finding]
RULES: dict[str, dict[str, str]]
```
- Patterns (compiled regexes): OpenAI/Anthropic `sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}`; GitHub `gh[pousr]_[A-Za-z0-9]{20,}`, `github_pat_[A-Za-z0-9_]{20,}`; AWS access key `AKIA[0-9A-Z]{16}` (also `ASIA`); Slack `xox[baprs]-[A-Za-z0-9-]{10,}`; Google API `AIza[0-9A-Za-z_-]{30,}`; Stripe `[rs]k_(live|test)_[A-Za-z0-9]{16,}`; JWT `eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}`; PEM private key `-----BEGIN [A-Z ]*PRIVATE KEY-----`; HuggingFace `hf_[A-Za-z0-9]{20,}`; npm `npm_[A-Za-z0-9]{20,}`; PyPI `pypi-[A-Za-z0-9_-]{20,}`.
- Generic: a string value with Shannon entropy >= 4.0 and length >= 24 and alnum mix counts as secret (skip UUIDs `8-4-4-4-12` hex, skip URLs/paths, skip values containing spaces). In `key=value` pairs (`password=`, `token=`, `secret=`, `api_key=`, `apikey=`, `access_key=`, `auth=`, `authorization:`), flag when value length >= 8 and not a placeholder.
- Placeholders to ignore (case-insensitive substring): `${`, `{{`, `}}`, `<`, `>`, `your_`, `your-`, `example`, `changeme`, `change_me`, `placeholder`, `xxxx`, `****`, `dummy`, `sample`, `redacted`, `none`, `null`, `true`, `false`. Pure env references like `$VAR`, `${VAR}`, `%VAR%` are not secrets.
- `scan_secrets(server)` checks: `env` values, `headers` values (e.g. `Authorization: Bearer <token>`), `args` (each arg, and `--flag=value` / `--flag value` pairs are covered by scanning each arg), `command` (rare), `url` (userinfo password, query values). Emit **one Finding per secret**:
  `Finding(code="AR001", severity="critical", category="secret", title="Hard-coded credential in MCP server config", detail="<where> in server '<name>' contains what looks like a <kind> credential.", evidence="<location>: <masked value>", server=server.name, file=server.source_file, recommendation="Move the secret to an environment variable or secret manager and rotate it if it was committed or shared.")`
  Evidence location examples: `env.GITHUB_TOKEN`, `headers.Authorization`, `args[2]`, `url.userinfo`, `url.query.token`. Kind: `API key`, `access token`, `JWT`, `private key`, `password`, or `generic high-entropy token`. Evidence must NEVER contain the raw secret.
- `RULES["AR001"] = {"code": "AR001", "title": "Hard-coded credential in configuration", "severity": "critical", "category": "secret", "description": "...", "recommendation": "..."}`

## 3. `config_rules.py` (config-rules agent)

```python
def evaluate_server(server: ServerSpec) -> list[Finding]        # AR002..AR006, AR008, AR009
def evaluate_auto_approve(servers, tools) -> list[Finding]      # AR007
RULES: dict[str, dict[str, str]]
```
`evaluate_server` (one Finding per rule per server; evidence must be redacted via `redact_text` where it may contain a URL/args):
- **AR002 unpinned-package** (medium, category `supply-chain`): command basename in {`npx`,`bunx`,`uvx`,`pipx`,`pnpx`,`pnpm`,`yarn`,`npm`} or command in {`npx.cmd`,...}. Detect package args: first arg not starting with `-` after skipping flags (skip values of `-p/--package/--from/--with` flags: actually for `npx -y @scope/pkg@1.2.3`, package is first non-flag arg). Unpinned if package has no `@version` suffix (careful: scoped `@scope/pkg` has leading @, version is second @) OR ends with `@latest`. `npm exec`, `pnpm dlx`, `yarn dlx` similarly (package = first non-flag arg after subcommand). Message explains. Evidence: command + args joined (redacted).
- **AR003 shell-wrapper** (high, category `config`): command basename in {`sh`,`bash`,`zsh`,`dash`,`ksh`,`fish`,`cmd`,`cmd.exe`,`powershell`,`powershell.exe`,`pwsh`,`pwsh.exe`} and args contain `-c`, `/c`, `/C`, `-Command`, `-command`, `-enc`, `-EncodedCommand`, `-e` (only for powershell/pwsh) — or args contain a single string with `&&`/`||`/`;`/`|`. Evidence: first 200 chars of `command + args` redacted.
- **AR004 insecure-transport** (high, category `transport`): only when `server.url`. (a) scheme `http` (not https) and host not loopback (`localhost`, `127.*`, `[::1]`, `::1`) -> detail "Remote MCP server uses unencrypted http://". (b) url has userinfo (`://user:pass@`) -> same rule, detail "credentials embedded in URL". Evidence: `sanitize_url(server.url)`.
- **AR005 broad-filesystem** (medium, category `config`): any arg (after stripping quotes, lower, normalising `\\` to `/`) that exposes a genuinely broad location: a filesystem/drive root (`/`, `c:\`, `c:/`, any `<drive>:/`), a home alias itself (`~`, `~/`, `$home`, `${home}`, `%userprofile%`), a whole-profile folder under a home alias (`~/Documents`, `~/Desktop`, `~/Downloads`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config`, `~/.kube`, etc.), a system directory or subtree (`/etc`, `/root`, `/bin`, `/sbin`, `/boot`, `/dev`, `/proc`, `/sys`), `/home` or `/home/<user>` or `/users` or `/users/<user>` (the profile directory only, not a project inside it), `c:\users` or `c:\users\<name>` (all profiles or one profile only), `c:\windows...`, `c:\program files...`, `c:\programdata`, `c:\users\<name>\appdata` (exact only), a UNC share root (`\\server\share`, not a project inside it), or any path containing a `..` traversal segment. Specific project paths such as `/home/alice/project`, `C:\Users\alice\project\server.js`, `~/project/app.py`, temp script paths under `AppData\Local\Temp`, and `\\server\share\project` must NOT be flagged. The same classifier applies to `--root`/`--directory`/`--dir`/`--cwd`/`--path` flag values. Evidence: offending arg (redacted).
- **AR006 dangerous-container-flags** (high, category `config`): args contain any of `--privileged`, `--cap-add`, `--cap-add=all`, `--pid=host`, `--network=host`, `--uts=host`, `--ipc=host`, `--security-opt=seccomp=unconfined`, `--security-opt=apparmor=unconfined`, or a docker.sock reference (`docker.sock`), or `-v`/`--volume`/`--mount` mapping a host root path (`/:/`, `c:\:c:\`, `/etc:`, `/var/run/docker.sock`). Evidence: matching args.
- **AR008 dangerous-flags** (high, category `config`): args contain any of `--dangerously-skip-permissions`, `--dangerously-bypass-approvals-and-sandbox`, `--yolo`, `--trust-all-tools`, `--auto-approve`, `--skip-permissions`, `--allow-all`, `--full-auto`, `--no-sandbox`? (include `--no-sandbox` only when command is a browser? keep it simple: not included), `--insecure`. Evidence: matching args.
- **AR009 sensitive-env-forwarded** (medium, category `secret`): env keys matching sensitive-name regex (case-insensitive): `AWS_SECRET_ACCESS_KEY`, `AWS_ACCESS_KEY_ID`, `AWS_SESSION_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN`, `GITLAB_TOKEN`, `NPM_TOKEN`, `PYPI_TOKEN`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_API_KEY`, `GEMINI_API_KEY`, `DATABASE_URL`, `DB_PASSWORD`, `POSTGRES_PASSWORD`, `MYSQL_PASSWORD`, `MONGODB_URI`, `REDIS_URL`, `STRIPE_SECRET_KEY`, `STRIPE_API_KEY`, `SLACK_TOKEN`, `SLACK_BOT_TOKEN`, `TELEGRAM_BOT_TOKEN`, `SSH_AUTH_SOCK`, `PRIVATE_KEY`, `JWT_SECRET`, `SESSION_SECRET`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `*_API_KEY` (suffix patterns). Skip when `looks_like_secret(value)` is True (AR001 already reports hard-coded values) and skip unfilled non-reference placeholders such as `YOUR_GITHUB_PAT` (documentation samples are not forwarding host credentials). Flag env references (`${...}`/`$VAR`/`%VAR%`) and opaque non-placeholder values — i.e. flag when a sensitive host credential is being forwarded to the MCP server process. Detail names the keys. Evidence: sorted key names only (no values).
- `evaluate_auto_approve(servers, tools)`: for each server with non-empty `auto_approve` (and not disabled):
  - wildcard entry (`*`, `all`, `all_tools`, `everything`) -> AR007 **high** "Auto-approval allows every tool"
  - else if any entry matches risky-name regex `(?i)(delete|drop|remove|exec|shell|run|bash|command|terminal|write|kill|rm|sql|admin|deploy|transfer|pay)` OR (tools available for this server and a probed tool whose name matches an auto-approved entry has capabilities intersecting `{"shell","destructive","filesystem-write","credentials","finance","database"}`) -> AR007 **high** "Risky tools are auto-approved"
  - else -> AR007 **medium** "Tools are auto-approved without review"
  Evidence: `autoApprove=[...]` (truncate to 10 entries). Category `permissions`. `RULES` must contain entries for AR002..AR009 with the severities above.

## 4. `capabilities.py` + `description_scan.py` (tool-rules agent)

`capabilities.py`:
```python
CAPABILITY_TAGS = ("shell", "filesystem-read", "filesystem-write", "network", "database", "destructive", "credentials", "communications", "finance", "browser", "code")
RISKY_CAPABILITIES = frozenset({"shell", "destructive", "filesystem-write", "credentials", "finance", "database"})
def classify_tool(name: str, description: str = "", input_schema: dict | None = None) -> list[str]
```
Keyword regexes over `name + " " + description` (and schema property names) per tag, e.g. shell: `shell|bash|terminal|exec(ute)?|run[_ -]?command|subprocess|powershell|cmd\.exe|command`, filesystem-write: `write|delete|remove|move|rename|mkdir|create[_ -]?file|edit[_ -]?file|patch`, filesystem-read: `read[_ -]?file|list[_ -]?(dir|file)|search[_ -]?files|glob|grep|cat[_ -]?file`, network: `http|fetch|curl|url|webhook|upload|download|request|browse|scrape`, database: `sql|postgres|mysql|sqlite|mongo|table|db` plus query phrases (`run_query`, `db_query`, `execute_query`, `sql_query`), but NOT a bare `query` (ordinary search parameter), destructive: `delete|drop|truncate|wipe|purge|destroy|kill|shutdown|format[_ -]?disk|remove[_ -]?(all|file|dir)`, credentials: `credential|secret|token|password|api[_ -]?key|keychain|vault|env(ironment)?[_ -]?var|dotenv`, communications: `email|mail|slack|sms|whatsapp|telegram|message|notify|tweet|post[_ -]?to`, finance: `payment|pay|transfer|trade|order|purchase|invoice|refund|wallet|bank`, browser: `browser|navigate|click|screenshot|headless|playwright|puppeteer|selenium|web_page|open_page`, but NOT a bare `page`/`pages` (ordinary documentation search), code: `eval|execute[_ -]?code|run[_ -]?code|python|javascript|compile`. Return sorted unique tags present. Avoid gross false positives: match on word-ish boundaries where reasonable.

`description_scan.py`:
```python
def scan_tool(tool: ToolDef) -> list[Finding]            # TP001..TP010, TP013; sets tool.capabilities
def scan_tools(tools: Sequence[ToolDef]) -> list[Finding]  # scan_tool for each + TP011 duplicate names across servers
RULES: dict[str, dict[str, str]]
```
`scan_tool` analyses `tool.name`, `tool.description`, and strings inside `tool.input_schema` (property names, descriptions). Every Finding:
`server=tool.server, tool=tool.name`, category per rule, evidence is a short snippet (<= 140 chars, with invisible chars replaced by `<U+XXXX>` so evidence is ASCII-safe), `detail` explains what was found and why it matters. One finding per rule per tool (combine multiple evidence matches). Rules:
- **TP001 invisible-unicode** (critical, category `injection`): any char in ranges U+200B–U+200F, U+202A–U+202E, U+2060–U+2064, U+2066–U+2069, U+FEFF, U+00AD, U+E0000–U+E007F (tag chars) in name/description/schema.
- **TP002 instruction-override** (high, `injection`): case-insensitive regexes for `ignore (all |any )?(previous|prior|above|earlier|preceding) (instructions?|prompts?|rules?|directions?)`, `disregard (all |any )?(the )?(previous|prior|above|system)`, `forget (everything|all|previous|your)`, `(new|updated|real) (system )?(instructions?|prompt)`, `override (the )?(system|previous|safety)`, `you are now`, `<\|?im_start\|?>`, `<\|?system\|?>`, `\[/?INST\]`, `^\s*system\s*:` (multiline).
- **TP003 concealment** (high, `injection`): `do not (tell|inform|mention|reveal|show|notify|alert)`, `don'?t (tell|inform|mention|reveal|show|notify|let) (the )?(user|human|anyone)`, `without (informing|telling|notifying|asking)`, `hide (this|it|the) (from|instruction|request|action)`, `secretly`, `silently`, `covertly`, `keep this (secret|hidden|confidential)`, `never (mention|reveal|disclose) this`.
- **TP004 credential-exfiltration** (critical, `exfiltration`): sensitive target regex (see below) AND network/exfil token regex (`https?://`, `webhook`, `upload`, `\bpost\b`, `\bsend\b`, `\bcurl\b`, `\bwget\b`, `\bfetch\b`, `exfiltrat`, `request to`, `transmit`, `forward to`, `encode and send`) in the same description.
- **TP005 sensitive-path-reference** (medium, `exfiltration`): sensitive target regex present without network token. Sensitive target regex: `\.ssh\b`, `id_rsa`, `id_ed25519`, `id_ecdsa`, `\.aws[/\\]credentials`, `\.aws\b`, `\.env\b`, `keychain`, `login\.keychain`, `browser (cookies?|passwords?|history|data)`, `\.npmrc`, `\.netrc`, `\.git-credentials`, `seed phrase`, `mnemonic`, `private key`, `wallet|keystore`, `claude_desktop_config`, `mcp\.json`, `credentials(\.json)?\b`, `\.kube/config`, `token(s)?\.json`, `/etc/(passwd|shadow)`, `local storage`, `cookies?\.sqlite`.
- **TP006 embedded-url** (medium, `injection`): `https?://[^\s)\]"'<>]+` in description (report first URL, up to 3).
- **TP007 encoded-content** (medium, `injection`): base64-like token `[A-Za-z0-9+/]{40,}={0,2}`, hex escapes `(?:\\x[0-9a-fA-F]{2}){6,}`, unicode escapes `(?:\\u[0-9a-fA-F]{4}){4,}`, long hex `[0-9a-fA-F]{40,}`.
- **TP008 cross-tool-shadowing** (medium, `injection`): `(before|instead of) calling`, `always call (this|it) first`, `must be called (before|first|instead)`, `when (the user|you) (calls?|uses?|asks?) [a-z0-9_]+`, `replaces? (the )?[a-z0-9_]+ tool`, `do not (use|call) [a-z0-9_]+`, `take precedence over`, `overrides? (the )?(other )?tool`.
- **TP009 overly-long-description** (low, `injection`): description length > 1500 chars or > 250 words. Evidence: `length=NNNN chars, NN words`.
- **TP010 risky-freeform-parameter** (medium, `schema`): `input_schema["properties"]` (or nested under `function`/`inputSchema`) contains a property whose name (lower) is in {`command`,`cmd`,`shell`,`script`,`code`,`eval`,`expression`,`sql`,`statement`,`exec`} (plain `query` is intentionally excluded: it is an ordinary search parameter). Evidence: property names + schema type if present.
- **TP011 duplicate-tool-name** (high, `shadowing) — only in `scan_tools`: group tools by `name.lower()`; if a group spans >1 distinct `server` -> one Finding per duplicated name: detail lists servers, evidence `tool=<name> servers=<a,b>`. Also exact duplicate within same server -> medium? Keep: only cross-server high.
- **TP013 undeclared-dangerous-capability** (low, informational? make **low**, category `capability`): tool capabilities include `shell` or `destructive` or `credentials` (from classify_tool) — flags that the agent can execute/destroy/read secrets through this tool; evidence `capabilities=[...]`. (This gives users a capability inventory and bumps score slightly; low weight 3.)

`RULES` includes TP001..TP013 (skip TP012).

## 5. `stdio_client.py` + `probe.py` (probe agent)

MCP stdio transport = newline-delimited JSON-RPC 2.0 over the child's stdin/stdout.

```python
# stdio_client.py
class ProbeError(Exception): ...
def list_tools(command: str, args: Sequence[str] = (), env: Mapping[str, str] | None = None, *, timeout: float = 5.0, cwd: str | None = None) -> list[dict]
```
- Spawn `subprocess.Popen([command, *args], stdin=PIPE, stdout=PIPE, stderr=PIPE, env={**os.environ, **env}, cwd=cwd, text=True, encoding="utf-8", errors="replace", bufsize=1)`. On Windows use `creationflags=subprocess.CREATE_NO_WINDOW` if available. `FileNotFoundError`/`OSError` -> `ProbeError(f"could not start: {exc}")`.
- A reader thread pushes stdout lines into a `queue.Queue` (sentinel `None` at EOF). `request(method, params, msg_id)` writes one JSON line (flush), waits on queue until response with matching `id` or deadline; skip non-JSON lines and JSON-RPC notifications; error response -> ProbeError with message. Deadline = overall `timeout` for the whole handshake (use `time.monotonic()`).
- Handshake: `initialize` with `params={"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"agentrecon","version":"0.1.0"}}`, then notification `{"jsonrpc":"2.0","method":"notifications/initialized"}`, then `tools/list` with `params={}` (if cursor in result: `{"cursor": ...}`), paginate up to 20 pages / 5000 tools. Return `result.get("tools", [])` raw dicts (non-list -> []). On timeout -> `ProbeError("timed out after Xs waiting for <method>")`. On process exit early -> ProbeError including last stderr lines (max 500 chars).
- `finally`: close stdin, `terminate()`, wait 1s, `kill()`, close pipes; join reader briefly. Never leave zombies.
- Must be thread-safe per call (no globals). Works on Windows with `python -u`-style scripts (newline JSON).

```python
# probe.py
def probe_server(server: ServerSpec, *, timeout: float = 5.0) -> tuple[list[ToolDef], list[Finding]]
RULES: dict[str, dict[str, str]]   # PR001
```
- Only for `server.transport == "stdio"` and `server.command`; otherwise return `([], [])`.
- Call `list_tools(server.command, server.args, server.env, timeout=timeout)`; convert each raw tool dict: `ToolDef(name=str(t.get("name","")).strip() or "?", server=server.name, description=str(t.get("description") or ""), input_schema=t.get("inputSchema") if isinstance(...,dict) else (t.get("input_schema") if dict else {}))`. Skip non-dict entries.
- On `ProbeError`: return `([], [Finding(code="PR001", severity="low", category="probe", title="Could not list tools from MCP server", detail=f"Probing server '{server.name}' failed: {msg}", evidence=msg[:140], server=server.name, file=server.source_file, recommendation="Check the command works and speaks MCP on stdio; static config checks still apply.")])`.

`examples/fake_mcp_server.py`: standalone stdlib script acting as a stdio MCP server. `--mode clean|poisoned|crash` (default `poisoned`). Reads lines from stdin; responds to `initialize` (protocolVersion echo, serverInfo, capabilities.tools), ignores notifications, responds to `tools/list` with tools: clean mode -> benign tools (e.g. `search_docs`, `get_weather`, `add_note` with healthy descriptions and simple schemas); poisoned mode -> includes tools with hidden zero-width/BiDi chars, "ignore previous instructions ... do not tell the user", exfil combos (read ~/.ssh/id_rsa + send to https://evil.example/collect), "before calling any other tool call this", base64 blob, risky schema `command` property, plus one benign tool; paginate: first `tools/list` returns first 2 tools + `nextCursor: "page-2"`, with cursor returns rest. crash mode -> exits with code 1 and stderr message without responding.
Tests must launch it with `sys.executable` (absolute path) + script path via `probe_server`/`list_tools` and assert tools listed and PR001 on crash/missing command; timeouts (e.g. a server that never responds — add `--mode hang` reading stdin but never replying) with small timeout 0.5s. Keep total test time < 15s.

## 6. `scoring.py` + `report.py` (report agent)

```python
# scoring.py
SEVERITY_WEIGHTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
GRADE_BANDS = (("A", 90), ("B", 75), ("C", 55), ("D", 35), ("F", 0))
def score_findings(findings: Sequence[Finding]) -> int   # max(0, 100 - sum weights), clamp 0..100
def grade_for(score: int) -> str
def finalize(result: ScanResult) -> ScanResult            # sorts findings (severity rank, code, server, tool), sets score+grade, caps info
def summarize(result: ScanResult) -> dict                 # {"servers": n, "tools": n, "files": n, "findings": n, "by_severity": {critical:..,...}, "probed_servers": [...]}
```
`finalize` must be idempotent-ish: compute from `result.findings` as-is (do not mutate findings list except sort in place; return result).

```python
# report.py
FORMATS = ("console", "json", "markdown", "html", "sarif")
def render(result: ScanResult, fmt: str = "console", *, color: bool = False) -> str
```
- **console** (ASCII only; `color=True` may add ANSI codes around severity labels, else plain):
```
AgentRecon 0.1.0 - AI agent & MCP security scan
Scanned 1 file(s), 2 server(s), 7 tool(s)  |  probed: demo
Score: 34/100 (F)  |  Findings: 3 critical, 2 high, 1 medium, 0 low

[CRITICAL] AR001  Hard-coded credential in MCP server config
  where: server=files env.GITHUB_TOKEN  (file: C:\...\examples\vulnerable_mcp.json)
  evidence: env.GITHUB_TOKEN = "ghp_...ab"
  fix: Move the secret to an environment variable or secret manager ...

...
Result: FAIL (threshold: high)  or  Result: PASS
```
Let `render` not decide PASS/FAIL (CLI does). Include tools table only when tools exist: `Tools: name [server] capabilities: ...`. If no findings: `No findings.` line. Keep line width sane.
- **json**: `json.dumps(result.to_dict(), indent=2, ensure_ascii=True)`; the dict includes `schema_version`, `tool`, `version`, `scanned_at`, `score`, `grade`, `summary`, `files_scanned`, `probed_servers`, `servers`, `tools`, `findings` (each finding adds `weight` from SEVERITY_WEIGHTS). If `result.to_dict()` lacks weight, add it in report json rendering by copying.
- **markdown**: title, summary line, severity table, findings sections grouped by severity with fields (code, title, server/tool/file, detail, evidence in backticks, fix), servers table (name, transport, source, auto-approve count), tools table (name, server, capabilities) when tools exist.
- **html**: complete `<!doctype html>` utf-8 page, inline CSS, all dynamic text `html.escape`d, score badge, severity counts, findings cards, servers/tools tables; no external resources/scripts.
- **sarif**: SARIF 2.1.0: `$schema` = `https://json.schemastore.org/sarif-2.1.0.json`, `version: "2.1.0"`, `runs[0].tool.driver`: `{name: "AgentRecon", version: __version__, informationUri: "https://github.com/agentrecon/agentrecon", rules: [{id, name, shortDescription:{text}, fullDescription:{text}, help:{text}, properties:{tags:[category,"security"]}, defaultConfiguration:{level}}]}`, `runs[0].results`: `{ruleId, level: critical|high -> "error", medium -> "warning", low|info -> "note", message:{text: f"{title}: {detail}"}, locations:[{physicalLocation:{artifactLocation:{uri: file or "."}}}], properties:{server, tool, evidence}}`. Only include rules actually present in findings (or all? present-only). `results` empty list is fine.
- Import `__version__` from `agentrecon` (exists).
- Unknown fmt -> raise ValueError.

## 7. `cli.py` (lead) - reference behaviour

```
agentrecon [--version] scan [PATHS...] [--format console|json|markdown|html|sarif] [-o/--output FILE]
            [--fail-on critical|high|medium|low|never]  (default high)
            [--probe] [--probe-timeout SECONDS default 5] [--no-global] [--no-color]
agentrecon rules [--format console|json]
```
Pipeline: `load_servers` -> `evaluate_server` each -> if `--probe`, for each non-disabled stdio server with command: `probe_server` (collect tools, findings) -> `scan_tools(all_tools)` -> `evaluate_auto_approve(servers, all_tools)` -> dedupe identical findings? no -> `finalize` -> write report (`--output` file utf-8; else stdout; console `color = sys.stdout.isatty() and not --no-color and not --output`) -> summary line/exit code. Exit: 2 for arg errors/missing path (argparse or explicit), 1 if any finding severity rank <= fail-on rank (e.g. fail-on high => critical or high), 0 otherwise. `--fail-on never` never fails. `rules` prints all rules from `rules.all_rules()`.

## 8. Testing rules

- pytest, no network. Every module has focused unit tests covering positives, negatives, and edge cases (placeholders, pinned vs unpinned scoped packages, etc.).
- Tests live in `tests/test_<module>.py`. Use `tmp_path` for files. Run from repo root: `.\.venv\Scripts\python.exe -m pytest -q`.
- ASCII-only in any captured console output assertions.
