"""Static configuration rules for AgentRecon (AR002..AR009)."""

from __future__ import annotations

import fnmatch
import re
from typing import Iterable, Sequence
from urllib.parse import urlsplit

from .models import Finding, ServerSpec, ToolDef
from .secret_scan import (
    is_env_reference,
    is_placeholder,
    looks_like_secret,
    redact_text,
    sanitize_url,
)

# ---------------------------------------------------------------------------
# Rule metadata
# ---------------------------------------------------------------------------

RULES: dict[str, dict[str, str]] = {
    "AR002": {
        "code": "AR002",
        "title": "Unpinned package in server launch command",
        "severity": "medium",
        "category": "supply-chain",
        "description": (
            "The server is launched through a package runner (npx, uvx, pipx, "
            "pnpm dlx, ...) with a package that has no pinned version or is "
            "pinned to @latest, so the resolved code can change without review."
        ),
        "recommendation": (
            "Pin the package to an exact version (for example "
            "@scope/pkg@1.2.3) and review updates before changing it."
        ),
    },
    "AR003": {
        "code": "AR003",
        "title": "Shell wrapper used to launch MCP server",
        "severity": "high",
        "category": "config",
        "description": (
            "The server command passes a command string or script to a shell "
            "(sh -c, cmd /c, powershell -Command, ...), which can hide "
            "arbitrary or injected commands and complicates review."
        ),
        "recommendation": (
            "Launch the MCP server executable directly with an argument list "
            "instead of wrapping it in a shell."
        ),
    },
    "AR004": {
        "code": "AR004",
        "title": "Insecure transport for remote MCP server",
        "severity": "high",
        "category": "transport",
        "description": (
            "The remote server URL uses unencrypted http:// to a non-loopback "
            "host or embeds credentials in the URL."
        ),
        "recommendation": (
            "Use https:// for remote MCP servers and supply credentials via "
            "headers or a secret manager rather than in the URL."
        ),
    },
    "AR005": {
        "code": "AR005",
        "title": "Broad filesystem path exposed to MCP server",
        "severity": "medium",
        "category": "config",
        "description": (
            "The server arguments reference a broad filesystem root, user "
            "home, system directory or parent traversal, expanding the files "
            "the MCP server can access."
        ),
        "recommendation": (
            "Restrict the server to a dedicated project directory instead of "
            "a filesystem root, home directory or system path."
        ),
    },
    "AR006": {
        "code": "AR006",
        "title": "Dangerous container flag in server args",
        "severity": "high",
        "category": "config",
        "description": (
            "The server is launched in a container with privileged flags, "
            "host namespaces, a Docker socket mount or a host root mount."
        ),
        "recommendation": (
            "Drop privileged/host-namespace flags and avoid mounting "
            "docker.sock or host root directories into the container."
        ),
    },
    "AR007": {
        "code": "AR007",
        "title": "Auto-approved tools without review",
        "severity": "high",
        "category": "permissions",
        "description": (
            "One or more tools are auto-approved by the client configuration, "
            "including wildcard approval or risky tools that can execute, "
            "delete, transfer or access credentials without confirmation."
        ),
        "recommendation": (
            "Remove wildcard auto-approval entries and require explicit "
            "confirmation for risky or destructive tools."
        ),
    },
    "AR008": {
        "code": "AR008",
        "title": "Dangerous agent flag in server args",
        "severity": "high",
        "category": "config",
        "description": (
            "The server is started with flags that disable permission checks, "
            "sandboxing or approval prompts."
        ),
        "recommendation": (
            "Remove permission-bypass and sandbox-disabling flags and run the "
            "server with least privilege."
        ),
    },
    "AR009": {
        "code": "AR009",
        "title": "Sensitive host credential forwarded to server",
        "severity": "medium",
        "category": "secret",
        "description": (
            "The server configuration forwards sensitive environment "
            "variables (tokens, password, API keys, credentials) from the "
            "host environment to the MCP server process."
        ),
        "recommendation": (
            "Forward only the specific credentials the server needs, prefer "
            "scoped tokens, and avoid passing broad host credential variables."
        ),
    },
}


def _finding(
    code: str,
    server: ServerSpec,
    detail: str,
    evidence: str,
) -> Finding:
    meta = RULES[code]
    return Finding(
        code=code,
        severity=meta["severity"],
        category=meta["category"],
        title=meta["title"],
        detail=detail,
        evidence=evidence,
        server=server.name,
        file=server.source_file,
        recommendation=meta["recommendation"],
    )


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _basename(command: str | None) -> str:
    if not command:
        return ""
    command = command.strip().strip("\"'")
    parts = re.split(r"[\\/]", command)
    return parts[-1].lower() if parts else ""


def _command_string(server: ServerSpec) -> str:
    pieces: list[str] = []
    if server.command:
        pieces.append(server.command)
    pieces.extend(str(arg) for arg in server.args)
    return redact_text(" ".join(pieces).strip())


# ---------------------------------------------------------------------------
# AR002 - unpinned package
# ---------------------------------------------------------------------------

_PACKAGE_RUNNERS = frozenset(
    {"npx", "bunx", "uvx", "pipx", "pnpx", "pnpm", "yarn", "npm"}
)

# Flags that consume the following argument as their value.
_VALUE_FLAGS = frozenset(
    {
        "-p",
        "--package",
        "--from",
        "--with",
        "-c",
        "--call",
        "--shell",
        "--registry",
        "--cache",
        "--userconfig",
        "--prefix",
        "--workspace",
        "-w",
        "--filter",
        "--env",
        "--python",
        "--index",
        "--index-url",
        "--extra-index-url",
        "--constraint",
        "--node-options",
        "--platform",
        "--arch",
        "--target",
        "--os",
        "--cpu",
        "--config",
    }
)

_PACKAGE_VALUE_FLAGS = frozenset({"-p", "--package", "--from", "--with"})


def _bare_command_name(command: str | None) -> str:
    base = _basename(command)
    for extension in (".cmd", ".exe", ".bat", ".ps1"):
        if base.endswith(extension):
            return base[: -len(extension)]
    return base


def _is_pinned_package(package: str) -> bool:
    package = package.strip().strip("\"'")
    if not package:
        return True
    if package.endswith("@latest"):
        return False
    if "==" in package:
        name, version = package.split("==", 1)
        return bool(name and version)
    if package.startswith("@"):
        # Scoped package: version marker is the second '@'.
        index = package.find("@", 1)
        if index == -1:
            return False
        return bool(package[index + 1 :])
    index = package.find("@")
    if index == -1:
        return False
    return bool(package[index + 1 :])


def _package_candidates(bare: str, args: Sequence[str]) -> list[str]:
    tokens = [str(arg) for arg in args]

    # npm exec / pnpm dlx / yarn dlx need their subcommand first.
    if bare in {"npm", "pnpm", "yarn"}:
        index = 0
        subcommand: str | None = None
        while index < len(tokens):
            token = tokens[index]
            if token.startswith("-"):
                flag = token.split("=", 1)[0].lower()
                if "=" not in token and flag in _VALUE_FLAGS:
                    index += 2
                else:
                    index += 1
                continue
            subcommand = token.lower()
            index += 1
            break
        if bare == "npm":
            if subcommand not in {"exec", "x"}:
                return []
        elif subcommand != "dlx":
            return []
        tokens = tokens[index:]

    if bare == "pipx":
        while tokens and tokens[0].lower() == "run":
            tokens = tokens[1:]
            break

    candidates: list[str] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "--":
            index += 1
            continue
        if token.startswith("-") and token != "-":
            if "=" in token:
                flag, value = token.split("=", 1)
                flag_lower = flag.lower()
                if (
                    flag_lower in _PACKAGE_VALUE_FLAGS
                    and value.strip()
                    and not value.startswith("-")
                    and "://" not in value
                ):
                    candidates.append(value)
                index += 1
                continue
            flag_lower = token.lower()
            if flag_lower in _VALUE_FLAGS:
                if index + 1 < len(tokens):
                    value = tokens[index + 1]
                    if (
                        flag_lower in _PACKAGE_VALUE_FLAGS
                        and value.strip()
                        and not value.startswith("-")
                        and "://" not in value
                    ):
                        candidates.append(value)
                    index += 2
                    continue
                index += 1
                continue
            index += 1
            continue
        # Package flags take precedence: the positional argument after them
        # is the executable to run, not the package itself.
        if not candidates:
            candidates.append(token)
        break
    return candidates


def _check_unpinned(server: ServerSpec) -> Finding | None:
    if not server.command:
        return None
    bare = _bare_command_name(server.command)
    if bare not in _PACKAGE_RUNNERS:
        return None
    candidates = _package_candidates(bare, server.args)
    if not candidates:
        return None
    unpinned = None
    for candidate in candidates:
        cleaned = candidate.strip().strip("\"'")
        if not cleaned:
            continue
        if not _is_pinned_package(cleaned):
            unpinned = cleaned
            break
    if unpinned is None:
        return None
    detail = (
        f"Server '{server.name}' launches unpinned package '{unpinned}' via "
        f"'{server.command}'; the resolved version can change without review."
    )
    return _finding("AR002", server, detail, _command_string(server))


# ---------------------------------------------------------------------------
# AR003 - shell wrapper
# ---------------------------------------------------------------------------

_SHELLS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    }
)
_POWERSHELLS = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
_SHELL_FLAGS_ANY = frozenset({"-c", "/c", "-command", "-enc", "-encodedcommand"})
_SHELL_FLAGS_PS = frozenset({"-e"})


def _check_shell_wrapper(server: ServerSpec) -> Finding | None:
    if not server.command:
        return None
    base = _basename(server.command)
    if base not in _SHELLS:
        return None
    args = [str(arg) for arg in server.args]
    matched_flag: str | None = None
    has_operator = False
    for arg in args:
        lowered = arg.lower()
        if lowered in _SHELL_FLAGS_ANY:
            matched_flag = matched_flag or arg
        if base in _POWERSHELLS and lowered in _SHELL_FLAGS_PS:
            matched_flag = matched_flag or arg
        if any(op in arg for op in ("&&", "||", ";", "|")):
            has_operator = True
    if matched_flag is None and not has_operator:
        return None
    reasons: list[str] = []
    if matched_flag is not None:
        reasons.append(f"shell flag '{matched_flag}'")
    if has_operator:
        reasons.append("shell command operator in an argument string")
    detail = (
        f"Server '{server.name}' is launched through shell '{server.command}' "
        f"with {' and '.join(reasons)}; commands passed to a shell are harder "
        "to review and may allow command injection."
    )
    evidence = _command_string(server)[:200]
    return _finding("AR003", server, detail, evidence)


# ---------------------------------------------------------------------------
# AR004 - insecure transport
# ---------------------------------------------------------------------------

_LOOPBACK_HOSTS = frozenset({"localhost", "::1", "0:0:0:0:0:0:0:1"})


def _is_loopback(hostname: str | None) -> bool:
    if not hostname:
        return False
    host = hostname.strip("[]").lower().rstrip(".")
    if host in _LOOPBACK_HOSTS:
        return True
    if host.startswith("127.") or host.startswith("::1:"):
        return True
    return False


def _check_insecure_transport(server: ServerSpec) -> Finding | None:
    if not server.url:
        return None
    url = server.url
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    netloc = parts.netloc or ""
    hostname = parts.hostname
    if hostname is None and netloc:
        hostname = netloc.rsplit("@", 1)[-1]
    reasons: list[str] = []
    if scheme == "http" and not _is_loopback(hostname):
        reasons.append("Remote MCP server uses unencrypted http://")
    if "@" in netloc:
        reasons.append("credentials embedded in URL")
    if not reasons:
        return None
    if len(reasons) == 2:
        detail = "Remote MCP server uses unencrypted http://; credentials embedded in URL"
    else:
        detail = reasons[0]
    return _finding("AR004", server, detail, sanitize_url(url))


# ---------------------------------------------------------------------------
# AR005 - broad filesystem args
# ---------------------------------------------------------------------------

_HOME_ALIASES = ("~", "$home", "${home}", "%userprofile%")
# Subdirectories of a home directory that are broad when exposed as a whole
# (or as any subtree below them). A specific project such as ~/project or
# C:\Users\alice\project is NOT considered broad.
_HOME_BROAD_DIRS = frozenset(
    {
        "documents",
        "desktop",
        "downloads",
        "pictures",
        "music",
        "videos",
        ".ssh",
        ".aws",
        ".gnupg",
        ".config",
        ".kube",
        ".azure",
        ".docker",
        ".npm",
        ".local",
        ".cache",
        ".mozilla",
        "appdata",  # exact AppData only; specific files below it are not broad
    }
)
_SYSTEM_DIRS = ("etc", "root", "bin", "sbin", "boot", "dev", "proc", "sys")
_WINDOWS_BROAD_DIRS = ("windows", "program files", "program files (x86)", "programdata")
_TRAVERSAL_RE = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
_DIRECTION_FLAG_RE = re.compile(
    r"^(--root|--directory|--dir|--cwd|--path)(?:=(.*))?$", re.IGNORECASE
)


def _strip_quotes(value: str) -> str:
    value = value.strip()
    while len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1].strip()
    return value


def _is_broad_path(value: str) -> bool:
    """Return True only for genuinely broad locations, not specific project paths.

    Examples that are broad: ``/``, ``C:\\``, ``~``, ``$HOME``, ``/etc``,
    ``/etc/nginx``, ``/home``, ``/home/alice``, ``/root``, ``C:\\Users``,
    ``C:\\Users\\alice``, ``C:\\Windows\\System32``, ``\\\\server\\share``,
    and any path containing a ``..`` traversal segment.

    Examples that are NOT broad: ``/home/alice/project``, ``~/project/app.py``,
    ``C:\\Users\\alice\\project\\server.js`` and ``\\\\server\\share\\project``.
    """
    candidate = _strip_quotes(value).strip().lower()
    if not candidate:
        return False
    unixish = candidate.replace("\\", "/")
    if _TRAVERSAL_RE.search(candidate):
        return True

    # UNC paths: only the share root is broad, not a project folder inside it.
    if unixish.startswith("//"):
        rest = unixish[2:].strip("/")
        parts = [part for part in rest.split("/") if part]
        return len(parts) <= 2

    # Drive-letter paths (any drive letter for roots; C: for system locations).
    drive_match = re.match(r"^([a-z]):(?:/(.*))?$", unixish)
    if drive_match:
        drive = drive_match.group(1)
        rest = (drive_match.group(2) or "").strip("/")
        parts = [part for part in rest.split("/") if part]
        if not parts:
            return True  # "C:" or "C:/" - entire drive
        lowered = [part.lower() for part in parts]
        if lowered[0] == "users":
            # C:\Users (all profiles) and C:\Users\<name> (one profile) are broad;
            # anything deeper is a specific project path.
            return len(parts) <= 2
        if drive == "c":
            if lowered[0] == "appdata":
                return len(parts) == 1
            first_two = " ".join(lowered[:2]) if len(lowered) >= 2 else lowered[0]
            if lowered[0] in {"windows", "programdata"} or first_two in {"program files", "program files (x86)"}:
                return True
        return False

    # POSIX absolute paths.
    if unixish.startswith("/"):
        parts = [part for part in unixish.strip("/").split("/") if part]
        if not parts:
            return True  # "/"
        first = parts[0]
        if first in _SYSTEM_DIRS:
            return True
        if first in {"home", "users"}:
            # /home and /home/<name> (the profile directory) are broad;
            # /home/<name>/project is a specific project.
            return len(parts) <= 2
        return False

    # Home-directory aliases: ~, ~/, $HOME, ${HOME}, %USERPROFILE%.
    if unixish == "~":
        return True
    for prefix in ("~/", "$home/", "${home}/", "%userprofile%/"):
        if unixish == prefix:
            return True
        if unixish.startswith(prefix):
            rest = [part for part in unixish[len(prefix):].strip("/").split("/") if part]
            if not rest:
                return True
            # Only known whole-profile folders (e.g. ~/.ssh, ~/Documents) are
            # broad; ~/project or ~/project/script.py are specific.
            first = rest[0]
            if first in _HOME_BROAD_DIRS:
                if first == "appdata":
                    return len(rest) == 1
                return True
            return False
    if unixish in {"$home", "${home}", "%userprofile%"}:
        return True
    return False


def _check_broad_filesystem(server: ServerSpec) -> Finding | None:
    offending: str | None = None
    for arg in server.args:
        raw = str(arg)
        cleaned = _strip_quotes(raw)
        if _is_broad_path(cleaned):
            offending = raw
            break
        match = _DIRECTION_FLAG_RE.match(cleaned)
        if match:
            flag, value = match.group(1), match.group(2)
            if value is not None and _is_broad_path(value):
                offending = raw
                break
            if value is None:
                # Separate flag value is checked as its own arg; nothing else.
                continue
    if offending is None:
        return None
    detail = (
        f"Server '{server.name}' passes broad filesystem path '{offending}' "
        "in its arguments, which can expose files outside the project."
    )
    return _finding("AR005", server, detail, redact_text(offending))


# ---------------------------------------------------------------------------
# AR006 - dangerous container flags
# ---------------------------------------------------------------------------

_DANGEROUS_CONTAINER_FLAGS = (
    "--privileged",
    "--cap-add",
    "--cap-add=all",
    "--pid=host",
    "--network=host",
    "--uts=host",
    "--ipc=host",
    "--security-opt=seccomp=unconfined",
    "--security-opt=apparmor=unconfined",
)

_DRIVE_ROOT_MOUNT_RE = re.compile(r"[a-z]:[\\/]:[a-z]:[\\/]")
_MOUNT_ROOT_RE = re.compile(
    r"(?:^|[,=])(?:source|src)=(?:/|[a-z]:[\\/])(?:,|$)", re.IGNORECASE
)
_VOLUME_FLAGS = frozenset({"-v", "--volume", "--mount"})


def _flag_in_arg(flag: str, arg_lower: str) -> bool:
    """Match a --flag token either as the whole arg or embedded in a string."""
    pattern = (
        r"(?:^|[\s'\"=;&|])" + re.escape(flag) + r"(?:$|[\s'\"=;&|])"
    )
    return re.search(pattern, arg_lower) is not None


def _container_arg_matches(raw: str) -> str | None:
    lowered = raw.strip().lower()
    for flag in _DANGEROUS_CONTAINER_FLAGS:
        if _flag_in_arg(flag, lowered):
            return flag
    if lowered == "--cap-add" or lowered.startswith("--cap-add="):
        return "--cap-add"
    if "docker.sock" in lowered:
        return "docker.sock"
    if lowered.startswith("/:/") or "/:/" in lowered:
        return "host root mount"
    if _DRIVE_ROOT_MOUNT_RE.search(lowered):
        return "host drive root mount"
    if "/etc:" in lowered or lowered.startswith("/etc:"):
        return "/etc mount"
    if _MOUNT_ROOT_RE.search(lowered):
        return "host root mount"
    return None


def _check_container_flags(server: ServerSpec) -> Finding | None:
    matched: list[str] = []
    for arg in server.args:
        raw = str(arg)
        if _container_arg_matches(raw) is not None:
            if raw not in matched:
                matched.append(raw)
            continue
        # Also catch "--volume /:/host" where the value is a separate arg;
        # the value itself matches above, so nothing else is needed here.
    if not matched:
        return None
    detail = (
        f"Server '{server.name}' passes dangerous container argument(s) "
        f"{', '.join(repr(item) for item in matched)}: privileged mode, host "
        "namespaces, docker.sock or host root mounts weaken isolation."
    )
    return _finding("AR006", server, detail, redact_text(" ".join(matched)))


# ---------------------------------------------------------------------------
# AR008 - dangerous agent flags
# ---------------------------------------------------------------------------

_DANGEROUS_FLAGS = (
    "--dangerously-skip-permissions",
    "--dangerously-bypass-approvals-and-sandbox",
    "--yolo",
    "--trust-all-tools",
    "--auto-approve",
    "--skip-permissions",
    "--allow-all",
    "--full-auto",
    "--insecure",
)


def _check_dangerous_flags(server: ServerSpec) -> Finding | None:
    matched: list[str] = []
    for arg in server.args:
        raw = str(arg)
        lowered = raw.strip().lower()
        for flag in _DANGEROUS_FLAGS:
            if _flag_in_arg(flag, lowered):
                if raw not in matched:
                    matched.append(raw)
                break
    if not matched:
        return None
    detail = (
        f"Server '{server.name}' is started with dangerous flag(s) "
        f"{', '.join(repr(item) for item in matched)} that disable permission "
        "checks, sandboxing or approval prompts."
    )
    return _finding("AR008", server, detail, redact_text(" ".join(matched)))


# ---------------------------------------------------------------------------
# AR009 - sensitive env forwarded
# ---------------------------------------------------------------------------

_SENSITIVE_ENV_EXACT = (
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "DATABASE_URL",
    "DB_PASSWORD",
    "POSTGRES_PASSWORD",
    "MYSQL_PASSWORD",
    "MONGODB_URI",
    "REDIS_URL",
    "STRIPE_SECRET_KEY",
    "STRIPE_API_KEY",
    "SLACK_TOKEN",
    "SLACK_BOT_TOKEN",
    "TELEGRAM_BOT_TOKEN",
    "SSH_AUTH_SOCK",
    "PRIVATE_KEY",
    "JWT_SECRET",
    "SESSION_SECRET",
)
_SENSITIVE_ENV_RE = re.compile(
    r"^(?:"
    + "|".join(_SENSITIVE_ENV_EXACT)
    + r"|.*_(?:SECRET|TOKEN|PASSWORD|API_KEY))$",
    re.IGNORECASE,
)


def _is_sensitive_env_key(key: str) -> bool:
    return bool(_SENSITIVE_ENV_RE.match(key))


def _check_sensitive_env(server: ServerSpec) -> Finding | None:
    forwarded: list[str] = []
    for key, raw_value in server.env.items():
        if not _is_sensitive_env_key(key):
            continue
        value = raw_value if isinstance(raw_value, str) else str(raw_value)
        if not value.strip():
            continue
        is_reference = is_env_reference(value)
        placeholder = is_placeholder(value)
        if looks_like_secret(value):
            # AR001 reports hard-coded secrets; only flag forwarding here.
            continue
        if placeholder and not is_reference:
            # Unfilled docs placeholders such as "YOUR_GITHUB_PAT" are not
            # host environment variables being forwarded.
            continue
        forwarded.append(key)
    if not forwarded:
        return None
    forwarded = sorted(set(forwarded))
    joined = ", ".join(forwarded)
    detail = (
        f"Server '{server.name}' forwards sensitive host environment "
        f"variable(s) {joined} to the MCP server process."
    )
    return _finding("AR009", server, detail, joined)


# ---------------------------------------------------------------------------
# Public per-server evaluation
# ---------------------------------------------------------------------------


def evaluate_server(server: ServerSpec) -> list[Finding]:
    """Evaluate AR002..AR006, AR008 and AR009 for a single server."""
    checks = (
        _check_unpinned,
        _check_shell_wrapper,
        _check_insecure_transport,
        _check_broad_filesystem,
        _check_container_flags,
        _check_dangerous_flags,
        _check_sensitive_env,
    )
    findings: list[Finding] = []
    for check in checks:
        finding = check(server)
        if finding is not None:
            findings.append(finding)
    return findings


# ---------------------------------------------------------------------------
# AR007 - auto-approved tools
# ---------------------------------------------------------------------------

_WILDCARDS = frozenset({"*", "all", "all_tools", "everything"})
_RISKY_TOOL_NAME_RE = re.compile(
    r"(delete|drop|remove|exec|shell|run|bash|command|terminal|write|kill|rm|"
    r"sql|admin|deploy|transfer|pay)",
    re.IGNORECASE,
)
_RISKY_CAPABILITIES = frozenset(
    {"shell", "destructive", "filesystem-write", "credentials", "finance", "database"}
)


def _evidence_auto_approve(entries: Sequence[str]) -> str:
    shown = list(entries[:10])
    rendered = ", ".join(str(entry) for entry in shown)
    if len(entries) > 10:
        rendered += ", ..."
    return f"autoApprove=[{rendered}]"


def _entry_matches_tool(entry: str, tool_name: str) -> bool:
    entry_lower = entry.lower()
    tool_lower = tool_name.lower()
    if entry_lower == tool_lower:
        return True
    try:
        return fnmatch.fnmatchcase(tool_lower, entry_lower)
    except Exception:
        return False


def evaluate_auto_approve(
    servers: Iterable[ServerSpec],
    tools: Iterable[ToolDef],
) -> list[Finding]:
    """Evaluate AR007 for every enabled server with auto-approved entries."""
    server_list = list(servers)
    tool_list = list(tools)
    findings: list[Finding] = []

    for server in server_list:
        if server.disabled:
            continue
        entries = [str(entry) for entry in server.auto_approve if str(entry).strip()]
        if not entries:
            continue
        evidence = _evidence_auto_approve(entries)
        meta = RULES["AR007"]

        wildcards = [entry for entry in entries if entry.strip().lower() in _WILDCARDS]
        if wildcards:
            severity = "high"
            title = "Auto-approval allows every tool"
            detail = (
                f"Server '{server.name}' auto-approves every tool via entry "
                f"'{wildcards[0]}', so no tool call requires user confirmation."
            )
        else:
            risky_entries = [
                entry for entry in entries if _RISKY_TOOL_NAME_RE.search(entry)
            ]
            server_tools = [
                tool for tool in tool_list if tool.server == server.name
            ]
            risky_tools: list[str] = []
            for tool in server_tools:
                capabilities = set(tool.capabilities or [])
                if not capabilities & _RISKY_CAPABILITIES:
                    continue
                if any(_entry_matches_tool(entry, tool.name) for entry in entries):
                    risky_tools.append(tool.name)
            if risky_entries or risky_tools:
                severity = "high"
                title = "Risky tools are auto-approved"
                reasons: list[str] = []
                if risky_entries:
                    reasons.append(
                        "auto-approved entries match risky tool names: "
                        + ", ".join(risky_entries)
                    )
                if risky_tools:
                    reasons.append(
                        "auto-approved probed tools expose risky capabilities: "
                        + ", ".join(sorted(set(risky_tools)))
                    )
                detail = (
                    f"Server '{server.name}' has risky auto-approval: "
                    + "; ".join(reasons)
                    + "."
                )
            else:
                severity = "medium"
                title = "Tools are auto-approved without review"
                detail = (
                    f"Server '{server.name}' auto-approves "
                    f"{len(entries)} tool(s) without confirmation."
                )

        findings.append(
            Finding(
                code="AR007",
                severity=severity,
                category=meta["category"],
                title=title,
                detail=detail,
                evidence=evidence,
                server=server.name,
                file=server.source_file,
                recommendation=meta["recommendation"],
            )
        )
    return findings
