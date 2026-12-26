"""Tests for agentrecon.secret_scan (AR001)."""

from __future__ import annotations

import pytest

from agentrecon.models import ServerSpec
from agentrecon.secret_scan import (
    RULES,
    looks_like_secret,
    mask_secret,
    redact_text,
    sanitize_url,
    scan_secrets,
)

# Test credentials deliberately avoid placeholder substrings (example, sample,
# your_, xxxx, none, null, dummy, ...).
def _j(*parts: str) -> str:
    """Join token fragments so test fixtures don't trigger push-protection scanners."""
    return "".join(parts)


OPENAI = _j("sk-proj-", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0")
ANTHROPIC = _j("sk-ant-", "api03-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6")
GITHUB = _j("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2")
GITHUB_PAT = _j("github_pat_", "A1b2C3d4E5f6G7H8I9J0K1")
AWS = _j("AKIA", "IOSFODNN7REALKEY")
ASIA = _j("ASIA", "IOSFODNN7REALKEY")
SLACK = _j("xoxb-", "123456789012-abcdefABCDEF")
GOOGLE = _j("AIza", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q")
STRIPE = _j("sk_", "live_", "A1b2C3d4E5f6G7h8I9j0K1l2")
STRIPE_R = _j("rk_", "test_", "A1b2C3d4E5f6G7h8I9j0K1l2")
JWT = _j("eyJhbGciOiJIUzI1NiJ9", ".eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".abcDEF123456")
PEM = "-----BEGIN RSA PRIVATE KEY-----"
HF = _j("hf_", "A1b2C3d4E5f6G7h8I9j0K1l2")
NPM = _j("npm_", "A1b2C3d4E5f6G7h8I9j0K1l2")
PYPI = _j("pypi-", "A1b2C3d4E5f6G7h8I9j0K1l2")
GENERIC = "aB3dE5gH7jK9mN1pQ3sT5uV7"

ALL_TOKENS = [
    (OPENAI, "API key"),
    (ANTHROPIC, "API key"),
    (GITHUB, "access token"),
    (GITHUB_PAT, "access token"),
    (AWS, "access token"),
    (ASIA, "access token"),
    (SLACK, "access token"),
    (GOOGLE, "API key"),
    (STRIPE, "API key"),
    (STRIPE_R, "API key"),
    (JWT, "JWT"),
    (PEM, "private key"),
    (HF, "access token"),
    (NPM, "access token"),
    (PYPI, "access token"),
    (GENERIC, "generic high-entropy token"),
]


def test_rules_metadata():
    assert set(RULES) == {"AR001"}
    rule = RULES["AR001"]
    assert rule["code"] == "AR001"
    assert rule["severity"] == "critical"
    assert rule["category"] == "secret"
    for key in ("title", "description", "recommendation"):
        assert isinstance(rule[key], str) and rule[key]


@pytest.mark.parametrize("token,kind", ALL_TOKENS)
def test_looks_like_secret_positives(token, kind):
    assert looks_like_secret(token) is True


@pytest.mark.parametrize(
    "value",
    [
        "",
        "hello world",
        "server.js",
        "https://api.github.com/v1",
        "/usr/local/bin/node",
        "123e4567-e89b-12d3-a456-426614174000",
        "550e8400-e29b-41d4-a716-446655440000",
        "$GITHUB_TOKEN",
        "${GITHUB_TOKEN}",
        "%USERPROFILE%",
        "your_api_key_here",
        "changeme12345",
        "change_me_please",
        "placeholder-token-value",
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "sk-your_api_key_here_1234567890",
        "ghp_xxxxxxxxxxxxxxxxxxxxxxxx",
        "<your-token>",
        "{{ secrets.TOKEN }}",
        "dummy-token-value",
        "sample-token-value",
        "redacted-token-value",
        "null",
        "true",
        "false",
        "none",
    ],
)
def test_looks_like_secret_negatives(value):
    assert looks_like_secret(value) is False


def test_looks_like_secret_key_value_pairs():
    assert looks_like_secret("password=supersecret123") is True
    assert looks_like_secret("token=abc12345") is True
    assert looks_like_secret("Authorization: Bearer abcdefgh123456") is True
    assert looks_like_secret("api_key=short") is False
    assert looks_like_secret("password=changeme12345") is False
    assert looks_like_secret("password=${DB_PASSWORD}") is False
    assert looks_like_secret("account=supersecret123") is False


def test_looks_like_secret_bearer_header_value():
    assert looks_like_secret(f"Bearer {GITHUB}") is True
    assert looks_like_secret(f"Basic {GITHUB}") is True
    assert looks_like_secret("Bearer ${TOKEN}") is False


def test_mask_secret_short_and_long():
    assert mask_secret("") == "***"
    assert mask_secret("abc") == "***"
    assert mask_secret("abcdef") == "***"
    masked = mask_secret("ghp_1234567890abcdef")
    assert masked.startswith("ghp")
    assert masked.endswith("ef")
    assert "..." in masked
    assert "ghp_1234567890abcdef" not in masked
    assert len(masked) < len("ghp_1234567890abcdef")


def test_mask_secret_ascii_only():
    masked = mask_secret("pa\u00e9\u00e8\u00ea\u00eb\u00ec\u00ed\u00ee")
    assert masked.isascii()
    assert "\u00e9" not in masked


def test_redact_text_patterns_and_pairs():
    text = f"Authorization: Bearer {GITHUB} and --api-key={OPENAI}"
    redacted = redact_text(text)
    assert GITHUB not in redacted
    assert OPENAI not in redacted
    assert "ghp" in redacted
    assert redacted.isascii()

    kv = redact_text("password=supersecret123 token=abc12345 user=bob")
    assert "supersecret123" not in kv
    assert "abc12345" not in kv
    assert "user=bob" in kv

    hello = f"payload {JWT} trailing"
    red = redact_text(hello)
    assert JWT not in red
    assert red.startswith("payload ")
    assert red.endswith(" trailing")


def test_redact_text_generic_and_placeholders():
    red = redact_text(f"value {GENERIC} here")
    assert GENERIC not in red
    placeholder_text = "token=${TOKEN} password=changeme12345 key=$API_KEY"
    assert redact_text(placeholder_text) == placeholder_text


def test_redact_text_idempotent_and_ascii():
    once = redact_text(f"Bearer {GITHUB} password=supersecret123")
    twice = redact_text(once)
    assert once == twice
    assert once.isascii()


def test_sanitize_url_strips_userinfo_and_masks_query():
    url = "https://alice:urlPassw0rd@api.example.org:8443/v1?token=abc12345&mode=fast"
    cleaned = sanitize_url(url)
    assert "alice" not in cleaned
    assert "urlPassw0rd" not in cleaned
    assert cleaned.startswith("https://api.example.org:8443/v1?")
    assert "mode=fast" in cleaned
    assert "abc12345" not in cleaned


def test_sanitize_url_preserves_placeholders_and_plain_urls():
    url = "https://api.example.org/v1?token=${TOKEN}&q=abc"
    cleaned = sanitize_url(url)
    assert "%24%7BTOKEN%7D" in cleaned or "${TOKEN}" in cleaned
    assert "q=abc" in cleaned
    plain = "https://api.example.org/v1/items?page=2"
    assert sanitize_url(plain) == plain


def test_sanitize_url_ipv6_and_no_userinfo():
    cleaned = sanitize_url("http://user:secretpass@[::1]:8080/mcp")
    assert cleaned == "http://[::1]:8080/mcp"


def _by_location(findings):
    return {finding.evidence.split(":", 1)[0]: finding for finding in findings}


def test_scan_secrets_env_github_token():
    server = ServerSpec(
        name="gh",
        source_file="config.json",
        command="npx",
        args=["-y", "server"],
        env={"GITHUB_TOKEN": GITHUB},
    )
    findings = scan_secrets(server)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.code == "AR001"
    assert finding.severity == "critical"
    assert finding.category == "secret"
    assert finding.title == "Hard-coded credential in MCP server config"
    assert finding.server == "gh"
    assert finding.file == "config.json"
    assert "env.GITHUB_TOKEN" in finding.evidence
    assert GITHUB not in finding.evidence
    assert GITHUB not in finding.detail
    assert "access token" in finding.detail
    assert "env.GITHUB_TOKEN" in finding.detail
    assert finding.evidence.isascii()


def test_scan_secrets_env_multiple_secrets_one_per_secret():
    server = ServerSpec(
        name="multi",
        env={"OPENAI_API_KEY": OPENAI, "AWS_ACCESS_KEY_ID": AWS},
    )
    findings = scan_secrets(server)
    locations = {finding.evidence.split(":", 1)[0] for finding in findings}
    assert locations == {"env.OPENAI_API_KEY", "env.AWS_ACCESS_KEY_ID"}
    assert len(findings) == 2
    for finding in findings:
        assert OPENAI not in finding.evidence
        assert AWS not in finding.evidence


def test_scan_secrets_headers_authorization_bearer():
    server = ServerSpec(
        name="remote",
        transport="http",
        url="https://mcp.example.org/mcp",
        headers={"Authorization": f"Bearer {GITHUB}"},
    )
    findings = scan_secrets(server)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.evidence.startswith("headers.Authorization: ghp")
    assert GITHUB not in finding.evidence
    assert "access token" in finding.detail


def test_scan_secrets_headers_opaque_bearer_value():
    server = ServerSpec(
        name="remote",
        headers={"Authorization": "Bearer opaqueToken12345"},
    )
    findings = scan_secrets(server)
    assert len(findings) == 1
    assert "opaqueToken12345" not in findings[0].evidence
    assert "access token" in findings[0].detail


def test_scan_secrets_args_patterns_pairs_and_entropy():
    server = ServerSpec(
        name="args",
        command="python",
        args=[
            "server.py",
            f"--token={GITHUB}",
            "--api-key",
            "plainsecretvalue123",
            GENERIC,
        ],
    )
    findings = scan_secrets(server)
    evidence = [finding.evidence for finding in findings]
    assert any(item.startswith("args[1]:") for item in evidence)
    assert any(item.startswith("args[3]:") for item in evidence)
    assert any(item.startswith("args[4]:") for item in evidence)
    assert not any(item.startswith("args[2]:") for item in evidence)
    combined = " ".join(evidence)
    for raw in (GITHUB, "plainsecretvalue123", GENERIC):
        assert raw not in combined
    for finding in findings:
        assert finding.evidence.isascii()


def test_scan_secrets_command():
    server = ServerSpec(name="cmd", command=f"/opt/bin/tool?key={OPENAI}")
    findings = scan_secrets(server)
    assert len(findings) == 1
    assert findings[0].evidence.startswith("command:")
    assert OPENAI not in findings[0].evidence


def test_scan_secrets_url_userinfo_and_query():
    server = ServerSpec(
        name="url",
        transport="http",
        url=f"https://user:urlPassw0rd@mcp.example.org/sse?token={GITHUB}&api_key=abc12345&ok=1",
    )
    findings = scan_secrets(server)
    locations = {finding.evidence.split(":", 1)[0] for finding in findings}
    assert "url.userinfo" in locations
    assert "url.query.token" in locations
    assert "url.query.api_key" in locations
    combined = " ".join(finding.evidence + " " + finding.detail for finding in findings)
    for raw in ("urlPassw0rd", GITHUB, "abc12345"):
        assert raw not in combined
    userinfo = next(f for f in findings if f.evidence.startswith("url.userinfo"))
    assert "password" in userinfo.detail


def test_scan_secrets_url_query_known_token_kind():
    server = ServerSpec(
        name="url2",
        url=f"https://mcp.example.org/mcp?key={OPENAI}",
    )
    findings = scan_secrets(server)
    assert len(findings) == 1
    assert findings[0].evidence.startswith("url.query.key:")
    assert "API key" in findings[0].detail
    assert OPENAI not in findings[0].evidence


@pytest.mark.parametrize(
    "value",
    [
        "${GITHUB_TOKEN}",
        "$GITHUB_TOKEN",
        "%GITHUB_TOKEN%",
        "your_github_token_here",
        "ctx7sk-...",
        "Bearer ctx7sk-...",
        "replace_me_with_real_token",
        "changeme12345",
        "ghp_xxxxxxxxxxxxxxxxxxxxxxxx",
        "<token>",
        "{{ secrets.GITHUB_TOKEN }}",
        "placeholder",
        "dummy",
        "sample",
        "redacted",
        "null",
        "true",
        "false",
        "none",
    ],
)
def test_scan_secrets_ignores_placeholders(value):
    server = ServerSpec(
        name="clean",
        env={"GITHUB_TOKEN": value},
        headers={"Authorization": f"Bearer {value}"},
        args=["--token", value, "--api-key", value],
        url=f"https://mcp.example.org/mcp?token={value}",
    )
    assert scan_secrets(server) == []


def test_scan_secrets_ignores_plain_configuration():
    server = ServerSpec(
        name="clean",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
        env={"NODE_ENV": "production", "LOG_LEVEL": "debug"},
        headers={"Accept": "application/json"},
        url="https://mcp.example.org/mcp?mode=read&page=2",
    )
    assert scan_secrets(server) == []


def test_scan_secrets_disabled_server_still_scanned():
    server = ServerSpec(name="off", disabled=True, env={"TOKEN": GITHUB})
    findings = scan_secrets(server)
    assert len(findings) == 1


def test_scan_secrets_does_not_flag_quoted_placeholder_args():
    server = ServerSpec(
        name="q",
        args=["--password=${DB_PASSWORD}", "--token", '"your_token_here"'],
    )
    assert scan_secrets(server) == []


def test_scan_secrets_multiple_secrets_same_value():
    server = ServerSpec(name="two", env={"A": f"{GITHUB} {OPENAI}"})
    findings = scan_secrets(server)
    assert len(findings) == 2
    assert all("env.A:" in finding.evidence for finding in findings)
    for finding in findings:
        assert GITHUB not in finding.evidence
        assert OPENAI not in finding.evidence
