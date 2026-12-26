"""Secret detection and redaction for AgentRecon (AR001)."""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .models import Finding, ServerSpec

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

# Ordered specific-first so that e.g. a GitHub token is not partly matched by
# the more generic OpenAI prefix. Earlier entries win over later ones on the
# same span.
PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "pem",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        "private key",
    ),
    (
        "jwt",
        re.compile(
            r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}"
        ),
        "JWT",
    ),
    (
        "github_pat",
        re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
        "access token",
    ),
    (
        "github",
        re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
        "access token",
    ),
    (
        "openai",
        re.compile(r"sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"),
        "API key",
    ),
    (
        "aws",
        re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
        "access token",
    ),
    (
        "slack",
        re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
        "access token",
    ),
    (
        "google",
        re.compile(r"AIza[0-9A-Za-z_-]{30,}"),
        "API key",
    ),
    (
        "stripe",
        re.compile(r"[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"),
        "API key",
    ),
    (
        "huggingface",
        re.compile(r"hf_[A-Za-z0-9]{20,}"),
        "access token",
    ),
    (
        "npm",
        re.compile(r"npm_[A-Za-z0-9]{20,}"),
        "access token",
    ),
    (
        "pypi",
        re.compile(r"pypi-[A-Za-z0-9_-]{20,}"),
        "access token",
    ),
]

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

# Pure environment-variable references (no secret material).
_ENV_REF_RE = re.compile(
    r"^(?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[^{}]+\}|%[A-Za-z_][A-Za-z0-9_]*%)$"
)

_PLACEHOLDER_SUBSTRINGS = (
    "${",
    "{{",
    "}}",
    "<",
    ">",
    "your_",
    "your-",
    "replace_me",
    "replace-me",
    "example",
    "changeme",
    "change_me",
    "placeholder",
    "xxxx",
    "****",
    "...",
    "dummy",
    "sample",
    "redacted",
    "none",
    "null",
    "true",
    "false",
)

# key=value / key: value pairs where the key looks credential-bearing.
_KV_RE = re.compile(
    r"(?P<key>(?:--)?[A-Za-z0-9_.-]*[A-Za-z0-9])"
    r"\s*(?P<sep>[:=])\s*"
    r"(?P<value>\"[^\"]*\"|'[^']*'|(?:Bearer\s+)?[^\s,;&]+)",
    re.IGNORECASE,
)

_SENSITIVE_KEY_WORDS = (
    r"password|passwd|pwd|token|secret|api[_-]?key|apikey|access[_-]?key|"
    r"accesskey|private[_-]?key|privatekey|auth|authorization|credential"
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:" + _SENSITIVE_KEY_WORDS + r")s?(?:$|[^a-z0-9])",
    re.IGNORECASE,
)

_URL_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:(?:" + _SENSITIVE_KEY_WORDS + r")s?|key|sig|signature|session)"
    r"(?:$|[^a-z0-9])",
    re.IGNORECASE,
)


def _is_sensitive_key(key: str) -> bool:
    return bool(_SENSITIVE_KEY_RE.search(key))


def _is_sensitive_url_key(key: str) -> bool:
    return bool(_URL_SENSITIVE_KEY_RE.search(key))


def is_env_reference(value: str) -> bool:
    """Return True when *value* is a pure env-var reference."""
    return bool(_ENV_REF_RE.match(value.strip()))


def is_placeholder(value: str) -> bool:
    """Return True for placeholders / env references that are not secrets."""
    stripped = value.strip()
    if not stripped:
        return True
    if _ENV_REF_RE.match(stripped):
        return True
    lowered = stripped.lower()
    return any(token in lowered for token in _PLACEHOLDER_SUBSTRINGS)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def _looks_generic_secret(value: str) -> bool:
    """High-entropy opaque token heuristic."""
    if len(value) < 24:
        return False
    if any(ch.isspace() for ch in value):
        return False
    if _UUID_RE.match(value):
        return False
    # Skip URLs and paths.
    if "://" in value or "/" in value or "\\" in value:
        return False
    if value.startswith((".", "~", "-")):
        return False
    if not any(ch.isalpha() for ch in value):
        return False
    if not any(ch.isdigit() for ch in value):
        return False
    return _shannon_entropy(value) >= 4.0


def _kind_for_key(key: str) -> str:
    lowered = key.lstrip("-").lower()
    if "private" in lowered and "key" in lowered:
        return "private key"
    if any(word in lowered for word in ("password", "passwd", "pwd")):
        return "password"
    if any(word in lowered for word in ("token", "auth")):
        return "access token"
    if any(word in lowered for word in ("key", "secret", "credential")):
        return "API key"
    return "generic high-entropy token"


def _strip_value_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _has_known_pattern(value: str) -> bool:
    return any(pattern.search(value) for _, pattern, _ in PATTERNS)


def _known_matches(text: str) -> list[tuple[int, int, str, str]]:
    """Return non-overlapping known-secret matches as (start, end, text, kind)."""
    candidates: list[tuple[int, int, str, str]] = []
    for _name, pattern, kind in PATTERNS:
        for match in pattern.finditer(text):
            candidates.append((match.start(), match.end(), match.group(0), kind))
    # Prefer earlier start, then longer match (specific ordering handles ties).
    candidates.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    selected: list[tuple[int, int, str, str]] = []
    last_end = -1
    for start, end, matched, kind in candidates:
        if start < last_end:
            continue
        selected.append((start, end, matched, kind))
        last_end = end
    return selected


def looks_like_secret(value: str) -> bool:
    """Heuristically decide whether *value* contains a credential."""
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped:
        return False
    if _ENV_REF_RE.match(stripped):
        return False
    lowered = stripped.lower()
    if any(token in lowered for token in _PLACEHOLDER_SUBSTRINGS):
        return False
    if _has_known_pattern(stripped):
        return True
    # key=value / authorization: pairs
    for match in _KV_RE.finditer(stripped):
        key = match.group("key")
        if not _is_sensitive_key(key):
            continue
        raw_value = match.group("value")
        candidate = _strip_value_quotes(raw_value)
        if candidate.lower().startswith("bearer "):
            candidate = candidate[7:].strip()
        if is_placeholder(candidate) or is_env_reference(candidate):
            continue
        if len(candidate) >= 8:
            return True
    # Whole value generic high-entropy token.
    if _looks_generic_secret(stripped):
        return True
    return False


def mask_secret(value: str) -> str:
    """Mask *value*; never returns the full value and always stays ASCII."""
    if not isinstance(value, str) or not value:
        return "***"
    if len(value) <= 6:
        return "***"
    masked = value[:3] + "..." + value[-2:]
    return masked.encode("ascii", "replace").decode("ascii")


def _mask_matches_in_value(value: str) -> str:
    """Mask known pattern occurrences within an arbitrary value."""
    matches = _known_matches(value)
    if not matches:
        return value
    pieces: list[str] = []
    cursor = 0
    for start, end, matched, _kind in matches:
        pieces.append(value[cursor:start])
        pieces.append(mask_secret(matched))
        cursor = end
    pieces.append(value[cursor:])
    return "".join(pieces)


def redact_text(text: str) -> str:
    """Redact recognised secrets and key=value credentials in *text*."""
    if not isinstance(text, str) or not text:
        return text

    def replace_kv(match: re.Match[str]) -> str:
        key = match.group("key")
        if not _is_sensitive_key(key):
            return match.group(0)
        raw_value = match.group("value")
        unquoted = _strip_value_quotes(raw_value)
        stripped_bearer = unquoted
        if unquoted.lower().startswith("bearer "):
            stripped_bearer = unquoted[7:].strip()
        if is_placeholder(stripped_bearer) or is_env_reference(stripped_bearer):
            return match.group(0)
        if len(stripped_bearer) < 8 and not _has_known_pattern(stripped_bearer):
            return match.group(0)
        if _has_known_pattern(unquoted):
            masked_value = _mask_matches_in_value(unquoted)
        else:
            masked_value = mask_secret(unquoted)
        quote = ""
        if raw_value[:1] in ('"', "'") and raw_value[-1:] == raw_value[:1]:
            quote = raw_value[0]
        return f"{key}{match.group('sep')}{quote}{masked_value}{quote}"

    text = _KV_RE.sub(replace_kv, text)

    # Replace remaining standalone known-pattern tokens.
    def replace_known(match: re.Match[str]) -> str:
        return mask_secret(match.group(0))

    for _name, pattern, _kind in PATTERNS:
        text = pattern.sub(replace_known, text)

    # Replace remaining standalone high-entropy tokens.
    def replace_token(match: re.Match[str]) -> str:
        token = match.group(0)
        if token.startswith(("**", "...")) and "..." in token:
            return token
        if _looks_generic_secret(token):
            return mask_secret(token)
        return token

    text = re.sub(r"\S+", replace_token, text)
    return text


def sanitize_url(url: str) -> str:
    """Strip userinfo and mask sensitive query parameter values."""
    if not isinstance(url, str) or not url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return redact_text(url)
    # Strip userinfo from netloc (handles host:port and IPv6 literals).
    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    query = parts.query
    if query:
        try:
            pairs = parse_qsl(query, keep_blank_values=True)
        except ValueError:
            pairs = []
        if pairs:
            sanitized_pairs: list[tuple[str, str]] = []
            for key, value in pairs:
                if (
                    _is_sensitive_url_key(key)
                    and not is_placeholder(value)
                    and not is_env_reference(value)
                ):
                    sanitized_pairs.append((key, mask_secret(value)))
                else:
                    sanitized_pairs.append((key, value))
            query = urlencode(sanitized_pairs, doseq=True)
        else:
            query = ""
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------


def _secrets_in_text(
    text: str,
    *,
    key_name: str | None = None,
) -> list[tuple[str, str]]:
    """Return (secret_value, kind) pairs found in *text*.

    When *key_name* is given (env/header/query parameter name), a non-placeholder
    value of at least 8 chars under a credential-like key is reported even when
    it does not look high entropy.
    """
    results: list[tuple[str, str]] = []
    if not isinstance(text, str) or not text.strip():
        return results
    stripped = text.strip()
    if _ENV_REF_RE.match(stripped):
        return results

    known = _known_matches(text)
    occupied: list[tuple[int, int]] = []
    for start, end, matched, kind in known:
        if is_placeholder(matched):
            continue
        results.append((matched, kind))
        occupied.append((start, end))

    # key=value / key: value pairs embedded in the text.
    for match in _KV_RE.finditer(text):
        key = match.group("key")
        if not _is_sensitive_key(key):
            continue
        value_start, value_end = match.span("value")
        if any(not (value_end <= s or value_start >= e) for s, e in occupied):
            continue
        raw_value = match.group("value")
        candidate = _strip_value_quotes(raw_value)
        token_candidate = candidate
        if candidate.lower().startswith("bearer "):
            token_candidate = candidate[7:].strip()
        if is_placeholder(token_candidate) or is_env_reference(token_candidate):
            continue
        if len(token_candidate) < 8 and not _has_known_pattern(token_candidate):
            continue
        results.append((token_candidate, _kind_for_key(key)))
        occupied.append((value_start, value_end))

    if key_name and _is_sensitive_key(key_name) and not results:
        candidate = stripped
        if candidate.lower().startswith("bearer "):
            candidate = candidate[7:].strip()
        if (
            not is_placeholder(candidate)
            and not is_env_reference(candidate)
            and len(candidate) >= 8
        ):
            results.append((candidate, _kind_for_key(key_name)))
            return results

    if not results and _looks_generic_secret(stripped):
        results.append((stripped, "generic high-entropy token"))

    return results


def _finding(
    server: ServerSpec,
    location: str,
    secret: str,
    kind: str,
) -> Finding:
    article = "an" if kind[:1].lower() in "aeiou" else "a"
    return Finding(
        code="AR001",
        severity="critical",
        category="secret",
        title="Hard-coded credential in MCP server config",
        detail=(
            f"{location} in server '{server.name}' contains what looks like "
            f"{article} {kind} credential."
        ),
        evidence=f"{location}: {mask_secret(secret)}",
        server=server.name,
        file=server.source_file,
        recommendation=(
            "Move the secret to an environment variable or secret manager and "
            "rotate it if it was committed or shared."
        ),
    )


def _scan_url(server: ServerSpec) -> list[Finding]:
    findings: list[Finding] = []
    url = server.url or ""
    if not url:
        return findings
    try:
        parts = urlsplit(url)
    except ValueError:
        return findings

    # Userinfo: user:password@host
    if "@" in parts.netloc:
        userinfo = parts.netloc.rsplit("@", 1)[0]
        if ":" in userinfo:
            _user, password = userinfo.split(":", 1)
            password = password.strip()
            if not is_placeholder(password) and not is_env_reference(password):
                if _has_known_pattern(password):
                    for _start, _end, matched, kind in _known_matches(password):
                        findings.append(
                            _finding(server, "url.userinfo", matched, kind)
                        )
                elif len(password) >= 8 or _looks_generic_secret(password):
                    findings.append(
                        _finding(server, "url.userinfo", password, "password")
                    )
        else:
            for _start, _end, matched, kind in _known_matches(userinfo):
                findings.append(_finding(server, "url.userinfo", matched, kind))

    # Query parameters.
    if parts.query:
        try:
            pairs = parse_qsl(parts.query, keep_blank_values=True)
        except ValueError:
            pairs = []
        for key, value in pairs:
            if not value:
                continue
            location = f"url.query.{key}"
            secrets = _secrets_in_text(value, key_name=key)
            for secret, kind in secrets:
                findings.append(_finding(server, location, secret, kind))
    return findings


def scan_secrets(server: ServerSpec) -> list[Finding]:
    """Scan one server configuration for hard-coded credentials."""
    findings: list[Finding] = []

    for key, value in server.env.items():
        location = f"env.{key}"
        for secret, kind in _secrets_in_text(value, key_name=key):
            findings.append(_finding(server, location, secret, kind))

    for key, value in server.headers.items():
        location = f"headers.{key}"
        for secret, kind in _secrets_in_text(value, key_name=key):
            findings.append(_finding(server, location, secret, kind))

    flagged_arg_indices: set[int] = set()
    for index, arg in enumerate(server.args):
        location = f"args[{index}]"
        secrets = _secrets_in_text(arg)
        if secrets:
            flagged_arg_indices.add(index)
            for secret, kind in secrets:
                findings.append(_finding(server, location, secret, kind))

    # Cover "--flag value" pairs where the value alone has no signal.
    for index, arg in enumerate(server.args):
        if not isinstance(arg, str):
            continue
        if not arg.startswith("-") or "=" in arg:
            continue
        key = arg.lstrip("-")
        if not _is_sensitive_key(key):
            continue
        next_index = index + 1
        if next_index >= len(server.args):
            continue
        if next_index in flagged_arg_indices:
            continue
        value = server.args[next_index]
        if not isinstance(value, str):
            continue
        if value.startswith("-"):
            continue
        candidate = value.strip()
        if is_placeholder(candidate) or is_env_reference(candidate):
            continue
        if _has_known_pattern(candidate):
            continue  # would already have been reported by the per-arg scan
        if len(candidate) < 8:
            continue
        flagged_arg_indices.add(next_index)
        findings.append(
            _finding(
                server,
                f"args[{next_index}]",
                candidate,
                _kind_for_key(key),
            )
        )

    if server.command:
        for secret, kind in _secrets_in_text(server.command):
            findings.append(_finding(server, "command", secret, kind))

    findings.extend(_scan_url(server))
    return findings


_RECOMMENDATION = (
    "Move the secret to an environment variable or secret manager and rotate "
    "it if it was committed or shared."
)

RULES: dict[str, dict[str, str]] = {
    "AR001": {
        "code": "AR001",
        "title": "Hard-coded credential in configuration",
        "severity": "critical",
        "category": "secret",
        "description": (
            "The configuration contains a credential such as an API key, "
            "access token, JWT, private key or password in env, headers, args, "
            "the command or the server URL."
        ),
        "recommendation": _RECOMMENDATION,
    }
}
