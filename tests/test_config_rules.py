"""Tests for agentrecon.config_rules (AR002..AR009)."""

from __future__ import annotations

import pytest

from agentrecon.config_rules import (
    RULES,
    evaluate_auto_approve,
    evaluate_server,
)
from agentrecon.models import ServerSpec, ToolDef
from agentrecon.secret_scan import looks_like_secret

GITHUB = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2"
OPENAI = "sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2"


def _codes(server: ServerSpec) -> list[str]:
    return [finding.code for finding in evaluate_server(server)]


def _one(server: ServerSpec, code: str):
    findings = evaluate_server(server)
    matches = [finding for finding in findings if finding.code == code]
    assert len(matches) == 1, f"expected one {code}, got {[f.code for f in findings]}"
    return matches[0]


# ---------------------------------------------------------------------------
# RULES metadata
# ---------------------------------------------------------------------------


def test_rules_metadata_complete():
    expected = {
        "AR002": ("medium", "supply-chain"),
        "AR003": ("high", "config"),
        "AR004": ("high", "transport"),
        "AR005": ("medium", "config"),
        "AR006": ("high", "config"),
        "AR007": ("high", "permissions"),
        "AR008": ("high", "config"),
        "AR009": ("medium", "secret"),
    }
    assert set(expected) <= set(RULES)
    for code, (severity, category) in expected.items():
        rule = RULES[code]
        assert set(rule) >= {
            "code",
            "title",
            "severity",
            "category",
            "description",
            "recommendation",
        }
        assert rule["code"] == code
        assert rule["severity"] == severity
        assert rule["category"] == category
        assert rule["title"]
        assert rule["description"]
        assert rule["recommendation"]


# ---------------------------------------------------------------------------
# AR002 unpinned package
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command,args",
    [
        ("npx", ["-y", "some-package"]),
        ("npx", ["-y", "@scope/pkg"]),
        ("npx", ["-y", "some-package@latest"]),
        ("npx", ["-y", "@scope/pkg@latest"]),
        ("npx.cmd", ["-y", "some-package"]),
        ("npx.exe", ["-y", "some-package"]),
        ("bunx", ["some-package"]),
        ("uvx", ["some-package"]),
        ("pipx", ["run", "some-package"]),
        ("pnpx", ["some-package"]),
        ("pnpm", ["dlx", "some-package"]),
        ("yarn", ["dlx", "some-package"]),
        ("npm", ["exec", "--yes", "some-package"]),
        ("npm", ["exec", "some-package"]),
        ("npx", ["-p", "some-package", "tool-cmd"]),
        ("npx", ["--package=some-package", "tool-cmd"]),
        ("uvx", ["--from", "some-package", "tool-cmd"]),
        ("C:\\Program Files\\nodejs\\npx.cmd", ["-y", "some-package"]),
    ],
)
def test_ar002_unpinned_positive(command, args):
    server = ServerSpec(name="s", command=command, args=args)
    finding = _one(server, "AR002")
    assert finding.severity == "medium"
    assert finding.category == "supply-chain"
    assert finding.server == "s"


@pytest.mark.parametrize(
    "command,args",
    [
        ("npx", ["-y", "some-package@1.2.3"]),
        ("npx", ["-y", "@scope/pkg@1.2.3"]),
        ("npx", ["-y", "@scope/pkg@1.2.3-beta.1"]),
        ("npx.cmd", ["-y", "some-package@2.0.0"]),
        ("bunx", ["some-package@1.0.0"]),
        ("uvx", ["some-package==1.0.0"]),
        ("uvx", ["--from", "some-package@1.0.0", "tool-cmd"]),
        ("pipx", ["run", "some-package@1.0.0"]),
        ("pnpm", ["dlx", "some-package@1.0.0"]),
        ("yarn", ["dlx", "@scope/pkg@1.2.3"]),
        ("npm", ["exec", "--yes", "some-package@1.2.3"]),
        ("npm", ["exec", "--", "some-package@1.2.3"]),
        ("npx", ["-p", "@scope/pkg@1.2.3", "tool-cmd"]),
        ("npx", ["-y", "--registry", "https://registry.npmjs.org", "some-package@1.2.3"]),
        ("python", ["server.py"]),
        ("node", ["server.js"]),
        ("npm", ["install", "some-package"]),
        ("pnpm", ["start"]),
        ("yarn", ["start"]),
        ("npx", ["-y"]),
        ("npx", []),
    ],
)
def test_ar002_pinned_or_unrelated_negative(command, args):
    server = ServerSpec(name="s", command=command, args=args)
    assert "AR002" not in _codes(server)


def test_ar002_evidence_redacted():
    server = ServerSpec(
        name="s",
        command="npx",
        args=["-y", f"--token={GITHUB}", "some-package"],
    )
    finding = _one(server, "AR002")
    assert GITHUB not in finding.evidence
    assert "npx" in finding.evidence
    assert finding.evidence.isascii()


# ---------------------------------------------------------------------------
# AR003 shell wrapper
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command,args",
    [
        ("sh", ["-c", "node server.js"]),
        ("bash", ["-c", "node server.js"]),
        ("zsh", ["-c", "node server.js"]),
        ("dash", ["-c", "node server.js"]),
        ("ksh", ["-c", "node server.js"]),
        ("fish", ["-c", "node server.js"]),
        ("cmd", ["/c", "node server.js"]),
        ("cmd", ["/C", "node server.js"]),
        ("cmd.exe", ["/c", "node server.js"]),
        ("powershell", ["-Command", "node server.js"]),
        ("powershell", ["-command", "node server.js"]),
        ("powershell", ["-enc", "AAAA"]),
        ("powershell.exe", ["-EncodedCommand", "AAAA"]),
        ("pwsh", ["-e", "node server.js"]),
        ("pwsh.exe", ["-c", "node server.js"]),
        ("bash", ["-x", "node server.js && echo done"]),
        ("sh", ["node server.js || true"]),
        ("cmd", ["/c", "node server.js; echo done"]),
        ("pwsh", ["-NoProfile", "-Command", "Get-Process | Stop-Process"]),
        ("/bin/bash", ["-c", "node server.js"]),
        ("C:\\Windows\\System32\\cmd.exe", ["/c", "node server.js"]),
    ],
)
def test_ar003_shell_wrapper_positive(command, args):
    server = ServerSpec(name="s", command=command, args=args)
    finding = _one(server, "AR003")
    assert finding.severity == "high"
    assert finding.category == "config"


@pytest.mark.parametrize(
    "command,args",
    [
        ("python", ["-c", "print(1)"]),
        ("node", ["-e", "console.log(1)"]),
        ("bash", ["script.sh"]),
        ("bash", []),
        ("bash", ["-lc", "node server.js"]),
        ("sh", ["-e", "server.sh"]),
        ("bash", ["-e", "server.sh"]),
        ("python", ["server.py", "--note", "a && b"]),
        ("node", ["server.js", "--filter", "a;b"]),
        ("pwsh", ["-NoProfile", "-File", "server.ps1"]),
        ("cmd.exe", ["/k", "node server.js"]),
    ],
)
def test_ar003_shell_wrapper_negative(command, args):
    server = ServerSpec(name="s", command=command, args=args)
    assert "AR003" not in _codes(server)


def test_ar003_evidence_truncated_and_redacted():
    args = ["-c", f"curl -H 'Authorization: Bearer {GITHUB}' https://x " + "a" * 300]
    server = ServerSpec(name="s", command="bash", args=args)
    finding = _one(server, "AR003")
    assert len(finding.evidence) <= 200
    assert GITHUB not in finding.evidence
    assert finding.evidence.isascii()


# ---------------------------------------------------------------------------
# AR004 insecure transport
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://mcp.example.org/mcp",
        "http://remote-host:8080/sse",
        "http://10.0.0.5/mcp",
        "https://user:urlPassw0rd@mcp.example.org/mcp",
        "https://user@mcp.example.org/mcp",
        "http://alice:secretpass@localhost:8080/mcp",
        "http://user:pass@[::1]:8080/mcp",
    ],
)
def test_ar004_positive(url):
    server = ServerSpec(name="s", transport="http", url=url)
    finding = _one(server, "AR004")
    assert finding.severity == "high"
    assert finding.category == "transport"


@pytest.mark.parametrize(
    "url",
    [
        "https://mcp.example.org/mcp",
        "http://localhost:8080/mcp",
        "http://localhost/mcp",
        "http://127.0.0.1:3000/mcp",
        "http://127.8.9.10/mcp",
        "http://[::1]:8080/mcp",
        "http://::1:8080/mcp",
        "sse://mcp.example.org/mcp",
    ],
)
def test_ar004_negative(url):
    server = ServerSpec(name="s", url=url)
    assert "AR004" not in _codes(server)


def test_ar004_details_and_evidence():
    http = ServerSpec(name="s", url="http://remote-host/mcp")
    finding = _one(http, "AR004")
    assert finding.detail == "Remote MCP server uses unencrypted http://"

    creds = ServerSpec(name="s", url="https://alice:urlPassw0rd@remote-host/mcp?token=abc12345")
    finding = _one(creds, "AR004")
    assert "credentials embedded in URL" in finding.detail
    assert "alice" not in finding.evidence
    assert "urlPassw0rd" not in finding.evidence
    assert "abc12345" not in finding.evidence

    both = ServerSpec(name="s", url="http://alice:urlPassw0rd@remote-host/mcp")
    finding = _one(both, "AR004")
    assert "unencrypted" in finding.detail
    assert "credentials embedded" in finding.detail
    assert "urlPassw0rd" not in finding.evidence

    no_url = ServerSpec(name="s", command="node", args=["server.js"])
    assert "AR004" not in _codes(no_url)


# ---------------------------------------------------------------------------
# AR005 broad filesystem
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        ["/"],
        ["C:\\"],
        ["c:/"],
        ["~"],
        ["~/"],
        ["$HOME"],
        ["${HOME}"],
        ["%USERPROFILE%"],
        ["/etc"],
        ["/etc/passwd"],
        ["/home"],
        ["/users"],
        ["/root"],
        ["c:\\users"],
        ["c:/users/alice"],
        ["c:\\users\\alice"],
        ["c:\\windows\\system32"],
        ["~/.ssh"],
        ["~/Documents"],
        ["/home/alice"],
        ["/etc/nginx"],
        ["\\\\server\\share"],
        ["../secret"],
        ["..\\secret"],
        ["foo/../../bar"],
        ["foo/.."],
        ['"/"'],
        ["'/etc'"],
        ["--root=/"],
        ["--path=../outside"],
        ["--dir", "/etc"],
        ["--root", "/"],
        ["--directory=.."],
        ["--cwd=C:\\"],
        ["--path", "/home/user"],
    ],
)
def test_ar005_broad_filesystem_positive(args):
    server = ServerSpec(name="s", command="node", args=["server.js", *args])
    finding = _one(server, "AR005")
    assert finding.severity == "medium"
    assert finding.category == "config"


@pytest.mark.parametrize(
    "args",
    [
        ["./data"],
        ["data/files"],
        ["src/index.js"],
        ["/".join(["workspace", "project"])],
        ["D:\\project\\data"],
        ["documentation"],
        ["foo..bar"],
        ["..hidden"],
        ["--root", "./project"],
        ["--path=./data"],
        ["--directory", "src"],
        ["--cwd", "workspace"],
        ["-v", "a:b"],
        # Specific project paths under home, temp or network shares are not broad.
        ["~/project"],
        ["--cwd", "~/project"],
        ["~/project/server.js"],
        ["/home/alice/project"],
        ["/Users/alice/project/server.js"],
        ["C:\\Users\\alice\\project\\server.js"],
        ["C:\\Users\\alice\\AppData\\Local\\Temp\\app\\server.py"],
        ["\\\\server\\share\\project"],
    ],
)
def test_ar005_broad_filesystem_negative(args):
    server = ServerSpec(name="s", command="node", args=["server.js", *args])
    assert "AR005" not in _codes(server)


def test_ar005_evidence_is_offending_arg_and_redacted():
    server = ServerSpec(name="s", command="node", args=["server.js", "~"])
    finding = _one(server, "AR005")
    assert finding.evidence == "~"
    secret_arg = ServerSpec(
        name="s", command="node", args=[f"{GITHUB}/../secret"]
    )
    finding = _one(secret_arg, "AR005")
    assert GITHUB not in finding.evidence


# ---------------------------------------------------------------------------
# AR006 dangerous container flags
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        ["--privileged"],
        ["--privileged=true"],
        ["--cap-add"],
        ["--cap-add=all"],
        ["--cap-add=SYS_ADMIN"],
        ["--pid=host"],
        ["--network=host"],
        ["--uts=host"],
        ["--ipc=host"],
        ["--security-opt=seccomp=unconfined"],
        ["--security-opt=apparmor=unconfined"],
        ["-v", "/var/run/docker.sock:/var/run/docker.sock"],
        ["--volume", "/var/run/docker.sock:/var/run/docker.sock"],
        ["--mount", "type=bind,source=/var/run/docker.sock,target=/docker.sock"],
        ["-v", "/:/host"],
        ["--volume=/:/host"],
        ["-v", "/etc:/etc"],
        ["-v", "c:\\:c:\\data"],
        ["--volume", "c:/:c:/data"],
        ["--mount", "type=bind,source=/,target=/host"],
    ],
)
def test_ar006_container_positive(args):
    server = ServerSpec(name="s", command="docker", args=["run", *args, "image"])
    finding = _one(server, "AR006")
    assert finding.severity == "high"
    assert finding.category == "config"


@pytest.mark.parametrize(
    "args",
    [
        ["-v", "./app:/app"],
        ["-v", "/data:/data"],
        ["--volume", "data:/data"],
        ["--mount", "type=bind,source=./src,target=/app"],
        ["--network=bridge"],
        ["--network", "host"],
        ["--pid=1234"],
        ["--cap-drop=ALL"],
        ["--read-only"],
        ["--memory=512m"],
    ],
)
def test_ar006_container_negative(args):
    server = ServerSpec(name="s", command="docker", args=["run", *args, "image"])
    assert "AR006" not in _codes(server)


def test_ar006_evidence_lists_matching_args():
    server = ServerSpec(
        name="s",
        command="docker",
        args=["run", "--privileged", "--network=host", "image"],
    )
    finding = _one(server, "AR006")
    assert "--privileged" in finding.evidence
    assert "--network=host" in finding.evidence
    assert "--read-only" not in finding.evidence


# ---------------------------------------------------------------------------
# AR008 dangerous flags
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "arg",
    [
        "--dangerously-skip-permissions",
        "--dangerously-bypass-approvals-and-sandbox",
        "--yolo",
        "--yolo=true",
        "--trust-all-tools",
        "--auto-approve",
        "--skip-permissions",
        "--allow-all",
        "--full-auto",
        "--insecure",
        "--insecure=true",
    ],
)
def test_ar008_dangerous_flags_positive(arg):
    server = ServerSpec(name="s", command="claude", args=[arg, "--mcp"])
    finding = _one(server, "AR008")
    assert finding.severity == "high"
    assert finding.category == "config"
    assert arg in finding.evidence


@pytest.mark.parametrize(
    "args",
    [
        ["--no-sandbox"],
        ["--trust"],
        ["--allowed-tools", "read"],
        ["--verbose"],
        ["--auto-approve-something"],
        ["--permission-mode", "plan"],
    ],
)
def test_ar008_dangerous_flags_negative(args):
    server = ServerSpec(name="s", command="claude", args=args)
    assert "AR008" not in _codes(server)


# ---------------------------------------------------------------------------
# AR009 sensitive env forwarded
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    [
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
        "MY_SECRET",
        "CUSTOM_TOKEN",
        "SERVICE_PASSWORD",
        "VENDOR_API_KEY",
        "github_token",
        "my_secret",
    ],
)
def test_ar009_sensitive_env_positive(key):
    server = ServerSpec(name="s", command="node", args=["server.js"], env={key: "${HOST_VALUE}"})
    finding = _one(server, "AR009")
    assert finding.severity == "medium"
    assert finding.category == "secret"
    assert key in finding.detail
    assert key in finding.evidence
    assert "${HOST_VALUE}" not in finding.evidence
    assert "${HOST_VALUE}" not in finding.detail


def test_ar009_references_and_opaque_values_flagged_placeholders_skipped():
    server = ServerSpec(
        name="s",
        env={
            "GITHUB_TOKEN": "$GITHUB_TOKEN",
            "OPENAI_API_KEY": "%OPENAI_API_KEY%",
            "DB_PASSWORD": "your_password_here",
            "CUSTOM_TOKEN": "someordinaryforwardedvalue",
        },
    )
    finding = _one(server, "AR009")
    # Only host env references and opaque values are forwarded credentials.
    # Unfilled documentation placeholders ("your_password_here") are skipped.
    assert finding.evidence == "CUSTOM_TOKEN, GITHUB_TOKEN, OPENAI_API_KEY"
    for value in (
        "$GITHUB_TOKEN",
        "%OPENAI_API_KEY%",
        "your_password_here",
        "someordinaryforwardedvalue",
    ):
        assert value not in finding.evidence
        assert value not in finding.detail


def test_ar009_skips_documentation_placeholders():
    server = ServerSpec(
        name="s",
        env={
            "GITHUB_PERSONAL_ACCESS_TOKEN": "YOUR_GITHUB_PAT",
            "OPENAI_API_KEY": "YOUR_API_KEY",
            "DB_PASSWORD": "changeme",
        },
    )
    assert "AR009" not in _codes(server)


def test_ar009_skips_hardcoded_secret_values():
    server = ServerSpec(
        name="s",
        env={"GITHUB_TOKEN": GITHUB, "OPENAI_API_KEY": OPENAI},
    )
    assert looks_like_secret(GITHUB)
    assert looks_like_secret(OPENAI)
    assert "AR009" not in _codes(server)


def test_ar009_ignores_non_sensitive_and_empty_keys():
    server = ServerSpec(
        name="s",
        env={
            "PATH": "/usr/bin",
            "NODE_ENV": "production",
            "LOG_LEVEL": "debug",
            "MY_SECRET": "",
            "EMPTY_TOKEN": "   ",
        },
    )
    assert "AR009" not in _codes(server)


def test_ar009_evidence_sorted():
    server = ServerSpec(
        name="s",
        env={
            "Z_CUSTOM_TOKEN": "${Z}",
            "A_CUSTOM_TOKEN": "${A}",
            "M_SECRET": "${M}",
        },
    )
    finding = _one(server, "AR009")
    assert finding.evidence == "A_CUSTOM_TOKEN, M_SECRET, Z_CUSTOM_TOKEN"


# ---------------------------------------------------------------------------
# evaluate_server behaviour
# ---------------------------------------------------------------------------


def test_evaluate_server_one_finding_per_rule():
    server = ServerSpec(
        name="everything",
        source_file="config.json",
        command="bash",
        args=["-c", "npx -y pkg --privileged --yolo /", "/"],
        env={"GITHUB_TOKEN": "${GITHUB_TOKEN}"},
        url="http://remote-host/mcp?token=abc12345",
    )
    findings = evaluate_server(server)
    codes = [finding.code for finding in findings]
    assert len(codes) == len(set(codes))
    assert set(codes) == {"AR003", "AR005", "AR006", "AR008", "AR009", "AR004"}
    for finding in findings:
        assert finding.server == "everything"
        assert finding.file == "config.json"
        assert finding.evidence.isascii()


def test_evaluate_server_clean_server_has_no_findings():
    server = ServerSpec(
        name="clean",
        command="node",
        args=["server.js"],
        env={"NODE_ENV": "production"},
        url=None,
    )
    assert evaluate_server(server) == []


def test_evaluate_server_disabled_still_checked():
    server = ServerSpec(
        name="off",
        disabled=True,
        command="node",
        args=["server.js", "/"],
    )
    codes = _codes(server)
    assert "AR005" in codes


# ---------------------------------------------------------------------------
# AR007 auto-approve
# ---------------------------------------------------------------------------


def _auto_finding(server, tools=()):
    findings = evaluate_auto_approve([server], list(tools))
    assert len(findings) == 1
    return findings[0]


@pytest.mark.parametrize("entry", ["*", "all", "all_tools", "everything", "ALL"])
def test_ar007_wildcard_high(entry):
    server = ServerSpec(name="s", auto_approve=[entry])
    finding = _auto_finding(server)
    assert finding.code == "AR007"
    assert finding.severity == "high"
    assert finding.category == "permissions"
    assert finding.title == "Auto-approval allows every tool"
    assert finding.evidence == f"autoApprove=[{entry}]"
    assert finding.server == "s"


@pytest.mark.parametrize(
    "entry",
    [
        "delete_file",
        "drop_table",
        "remove_item",
        "exec_command",
        "run_shell",
        "bash",
        "terminal",
        "write_file",
        "kill_process",
        "sql_query",
        "admin_panel",
        "deploy_app",
        "transfer_funds",
        "pay_invoice",
        "read_file",
    ],
)
def test_ar007_risky_entry_name_high(entry):
    server = ServerSpec(name="s", auto_approve=[entry])
    finding = _auto_finding(server)
    if entry == "read_file":
        assert finding.severity == "medium"
        assert finding.title == "Tools are auto-approved without review"
    else:
        assert finding.severity == "high"
        assert finding.title == "Risky tools are auto-approved"


def test_ar007_risky_capability_via_probed_tool():
    server = ServerSpec(name="s", auto_approve=["harmless_name"])
    tool = ToolDef(
        name="harmless_name",
        server="s",
        capabilities=["shell"],
    )
    finding = _auto_finding(server, [tool])
    assert finding.severity == "high"
    assert finding.title == "Risky tools are auto-approved"
    assert "harmless_name" in finding.detail


@pytest.mark.parametrize(
    "capability",
    ["shell", "destructive", "filesystem-write", "credentials", "finance", "database"],
)
def test_ar007_each_risky_capability(capability):
    server = ServerSpec(name="s", auto_approve=["tool_x"])
    tool = ToolDef(name="tool_x", server="s", capabilities=[capability])
    finding = _auto_finding(server, [tool])
    assert finding.severity == "high"
    assert finding.title == "Risky tools are auto-approved"


def test_ar007_non_risky_capabilities_medium():
    server = ServerSpec(name="s", auto_approve=["tool_x"])
    tool = ToolDef(
        name="tool_x",
        server="s",
        capabilities=["network", "communications", "browser"],
    )
    finding = _auto_finding(server, [tool])
    assert finding.severity == "medium"
    assert finding.title == "Tools are auto-approved without review"


def test_ar007_tool_on_other_server_not_counted():
    server = ServerSpec(name="s", auto_approve=["tool_x"])
    other = ToolDef(name="tool_x", server="other", capabilities=["shell"])
    finding = _auto_finding(server, [other])
    assert finding.severity == "medium"


def test_ar007_unmatched_risky_tool_not_counted():
    server = ServerSpec(name="s", auto_approve=["tool_a"])
    tool = ToolDef(name="tool_b", server="s", capabilities=["shell"])
    finding = _auto_finding(server, [tool])
    assert finding.severity == "medium"


def test_ar007_medium_title_and_severity():
    server = ServerSpec(name="s", auto_approve=["read_file", "search_docs"])
    finding = _auto_finding(server)
    assert finding.severity == "medium"
    assert finding.title == "Tools are auto-approved without review"
    assert finding.category == "permissions"
    assert finding.evidence == "autoApprove=[read_file, search_docs]"


def test_ar007_skips_disabled_and_empty():
    disabled = ServerSpec(name="off", disabled=True, auto_approve=["*"])
    empty = ServerSpec(name="empty", auto_approve=[])
    assert evaluate_auto_approve([disabled, empty], []) == []


def test_ar007_wildcard_and_risky_prefers_wildcard():
    server = ServerSpec(name="s", auto_approve=["delete_file", "*"])
    finding = _auto_finding(server)
    assert finding.severity == "high"
    assert finding.title == "Auto-approval allows every tool"


def test_ar007_evidence_truncates_to_10_entries():
    entries = [f"tool_{index:02d}" for index in range(15)]
    server = ServerSpec(name="s", auto_approve=entries)
    finding = _auto_finding(server)
    assert "tool_00" in finding.evidence
    assert "tool_09" in finding.evidence
    assert "tool_10" not in finding.evidence
    assert "..." in finding.evidence
    assert finding.evidence.startswith("autoApprove=[")
    assert finding.evidence.endswith("]")


def test_evaluate_auto_approve_multiple_servers():
    servers = [
        ServerSpec(name="a", auto_approve=["*"]),
        ServerSpec(name="b", auto_approve=["read_file"]),
        ServerSpec(name="c", auto_approve=[]),
        ServerSpec(name="d", disabled=True, auto_approve=["*"]),
    ]
    findings = evaluate_auto_approve(servers, [])
    by_server = {finding.server: finding for finding in findings}
    assert set(by_server) == {"a", "b"}
    assert by_server["a"].severity == "high"
    assert by_server["b"].severity == "medium"
