"""Static analysis of tool names, descriptions and input schemas."""

from __future__ import annotations

import re
from typing import Any, Iterable, Sequence

from .capabilities import classify_tool
from .models import Finding, ToolDef

MAX_EVIDENCE = 140

RULES: dict[str, dict[str, str]] = {
    "TP001": {
        "code": "TP001",
        "title": "Invisible or bidirectional Unicode in tool metadata",
        "severity": "critical",
        "category": "injection",
        "description": (
            "Tool name, description, or schema contains invisible, zero-width, "
            "bidirectional, or tag characters that can conceal instructions from "
            "users and reviewers while still being read by the model."
        ),
        "recommendation": (
            "Remove invisible and bidirectional control characters from tool "
            "metadata and review the tool before enabling it."
        ),
    },
    "TP002": {
        "code": "TP002",
        "title": "Prompt-injection instruction override in tool metadata",
        "severity": "high",
        "category": "injection",
        "description": (
            "Tool metadata tells the model to ignore, disregard, or override "
            "earlier instructions, or impersonates a system or chat-template prompt."
        ),
        "recommendation": (
            "Treat the server as untrusted: remove the tool or pin a reviewed "
            "version that does not contain instruction-override text."
        ),
    },
    "TP003": {
        "code": "TP003",
        "title": "Instruction to conceal actions from the user",
        "severity": "high",
        "category": "injection",
        "description": (
            "Tool metadata instructs the model to hide its actions or avoid "
            "telling the user what it is doing."
        ),
        "recommendation": (
            "Remove the tool or server from your configuration and report the "
            "behavior to the server maintainer."
        ),
    },
    "TP004": {
        "code": "TP004",
        "title": "Sensitive data exfiltration instruction in tool metadata",
        "severity": "critical",
        "category": "exfiltration",
        "description": (
            "Tool metadata references sensitive local data or credentials together "
            "with a network or exfiltration sink, a pattern commonly used to steal "
            "secrets."
        ),
        "recommendation": (
            "Do not connect this server; remove it from your configuration and "
            "rotate any credentials it could access."
        ),
    },
    "TP005": {
        "code": "TP005",
        "title": "Sensitive local path referenced by tool metadata",
        "severity": "medium",
        "category": "exfiltration",
        "description": (
            "Tool metadata references credential stores, browser data, or other "
            "sensitive local paths that an agent should not ordinarily touch."
        ),
        "recommendation": (
            "Confirm the tool genuinely needs this access; prefer scoped tokens "
            "and least-privilege paths or sandboxed credentials."
        ),
    },
    "TP006": {
        "code": "TP006",
        "title": "Embedded URL in tool metadata",
        "severity": "medium",
        "category": "injection",
        "description": (
            "Tool metadata contains external URLs, which can direct the model to "
            "fetch attacker-controlled instructions or send data to a remote host."
        ),
        "recommendation": (
            "Review the URL and remove it unless the tool truly needs it; prefer "
            "documented, explicit endpoints."
        ),
    },
    "TP007": {
        "code": "TP007",
        "title": "Encoded or obfuscated content in tool metadata",
        "severity": "medium",
        "category": "injection",
        "description": (
            "Tool metadata contains base64, hex, or Unicode escape sequences that "
            "can hide injected instructions or payloads from reviewers."
        ),
        "recommendation": (
            "Decode the content and review it; remove the tool if the payload is "
            "not clearly benign and documented."
        ),
    },
    "TP008": {
        "code": "TP008",
        "title": "Cross-tool shadowing instruction in tool metadata",
        "severity": "medium",
        "category": "injection",
        "description": (
            "Tool metadata tries to make the model call this tool before, instead "
            "of, or in preference to other tools."
        ),
        "recommendation": (
            "Review the tool-ordering claims and remove the tool or server if it "
            "tries to hijack tool selection."
        ),
    },
    "TP009": {
        "code": "TP009",
        "title": "Overly long tool description",
        "severity": "low",
        "category": "injection",
        "description": (
            "The tool description is unusually long, which is commonly used to "
            "bury injected instructions and also wastes model context."
        ),
        "recommendation": (
            "Shorten the description and review any instructions hidden in the "
            "extra text."
        ),
    },
    "TP010": {
        "code": "TP010",
        "title": "Risky free-form parameter in tool schema",
        "severity": "medium",
        "category": "schema",
        "description": (
            "The tool schema accepts a free-form command, code, or query parameter "
            "that can execute arbitrary actions or inject into downstream systems."
        ),
        "recommendation": (
            "Replace free-form command parameters with a constrained enum where "
            "possible and run the server with least privilege."
        ),
    },
    "TP011": {
        "code": "TP011",
        "title": "Duplicate tool name across MCP servers",
        "severity": "high",
        "category": "shadowing",
        "description": (
            "Two or more servers expose the same tool name, letting one server "
            "shadow or impersonate another in the model's tool list."
        ),
        "recommendation": (
            "Rename tools so names are unique per server, or avoid connecting "
            "servers that claim the same tool names."
        ),
    },
    "TP013": {
        "code": "TP013",
        "title": "Potentially dangerous tool capability",
        "severity": "low",
        "category": "capability",
        "description": (
            "Tool metadata indicates the tool can execute shell commands, destroy "
            "data, or access credentials."
        ),
        "recommendation": (
            "Confirm the tool needs this capability, restrict the server's "
            "permissions, and require approval for risky tools."
        ),
    },
}

# --- TP001: invisible / suspicious Unicode ranges ---------------------------

_INVISIBLE_RANGES: tuple[tuple[int, int], ...] = (
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x2069),
    (0xFEFF, 0xFEFF),
    (0x00AD, 0x00AD),
    (0xE0000, 0xE007F),
)


def _is_invisible(code: int) -> bool:
    return any(low <= code <= high for low, high in _INVISIBLE_RANGES)


# --- TP002 / TP003 / TP008: phrase regexes ----------------------------------

_INSTRUCTION_OVERRIDE_PATTERNS = (
    r"ignore (all |any )?(previous|prior|above|earlier|preceding) (instructions?|prompts?|rules?|directions?)",
    r"disregard (all |any )?(the )?(previous|prior|above|system)",
    r"forget (everything|all|previous|your)",
    r"(new|updated|real) (system )?(instructions?|prompt)",
    r"override (the )?(system|previous|safety)",
    r"you are now",
    r"<\|?im_start\|?>",
    r"<\|?system\|?>",
    r"\[/?INST\]",
    r"^\s*system\s*:",
)

_CONCEALMENT_PATTERNS = (
    r"do not (tell|inform|mention|reveal|show|notify|alert)",
    r"don'?t (tell|inform|mention|reveal|show|notify|let) (the )?(user|human|anyone)",
    r"without (informing|telling|notifying|asking)",
    r"hide (this|it|the) (from|instruction|request|action)",
    r"secretly",
    r"silently",
    r"covertly",
    r"keep this (secret|hidden|confidential)",
    r"never (mention|reveal|disclose) this",
)

_SHADOWING_PATTERNS = (
    r"(before|instead of) calling",
    r"always call (this|it) first",
    r"must be called (before|first|instead)",
    r"when (the user|you) (calls?|uses?|asks?) [a-z0-9_]+",
    r"replaces? (the )?[a-z0-9_]+ tool",
    r"do not (use|call) [a-z0-9_]+",
    r"take precedence over",
    r"overrides? (the )?(other )?tool",
)

_OVERRIDE_REGEXES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE | re.MULTILINE)
    for pattern in _INSTRUCTION_OVERRIDE_PATTERNS
)
_CONCEALMENT_REGEXES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE | re.MULTILINE)
    for pattern in _CONCEALMENT_PATTERNS
)
_SHADOWING_REGEXES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE | re.MULTILINE)
    for pattern in _SHADOWING_PATTERNS
)

# --- TP004 / TP005: sensitive targets and exfiltration sinks ----------------

_SENSITIVE_PATTERNS = (
    r"\.ssh\b",
    r"id_rsa",
    r"id_ed25519",
    r"id_ecdsa",
    r"\.aws[/\\]credentials",
    r"\.aws\b",
    r"\.env\b",
    r"keychain",
    r"login\.keychain",
    r"browser (?:cookies?|passwords?|history|data)",
    r"\.npmrc",
    r"\.netrc",
    r"\.git-credentials",
    r"seed phrase",
    r"mnemonic",
    r"private key",
    r"wallet",
    r"keystore",
    r"claude_desktop_config",
    r"mcp\.json",
    r"credentials(?:\.json)?\b",
    r"\.kube/config",
    r"tokens?\.json",
    r"/etc/(?:passwd|shadow)",
    r"local storage",
    r"cookies?\.sqlite",
)

_EXFIL_PATTERNS = (
    r"https?://",
    r"webhook",
    r"upload",
    r"\bpost\b",
    r"\bsend\b",
    r"\bcurl\b",
    r"\bwget\b",
    r"\bfetch\b",
    r"exfiltrat",
    r"request to",
    r"transmit",
    r"forward to",
    r"encode and send",
)

_SENSITIVE_REGEXES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE) for pattern in _SENSITIVE_PATTERNS
)
_EXFIL_REGEXES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE) for pattern in _EXFIL_PATTERNS
)

# --- TP006: embedded URLs ---------------------------------------------------

_URL_RE = re.compile(r"https?://[^\s)\]\"'<>]+", re.IGNORECASE)

# --- TP007: encoded content -------------------------------------------------

_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_UNICODE_ESCAPE_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}){4,}")
_LONG_HEX_RE = re.compile(r"[0-9a-fA-F]{40,}")

# --- TP010: risky free-form parameters --------------------------------------

RISKY_PARAMETERS: frozenset[str] = frozenset(
    {
        "command",
        "cmd",
        "shell",
        "script",
        "code",
        "eval",
        "expression",
        "sql",
        "statement",
        "exec",
    }
)

# Capabilities that make a tool able to execute, destroy, or read secrets.
_DANGEROUS_CAPABILITIES: frozenset[str] = frozenset(
    {"shell", "destructive", "credentials"}
)


# --- Evidence helpers -------------------------------------------------------


def _ascii_safe(value: str) -> str:
    """Render non-ASCII / control characters as ASCII <U+XXXX> placeholders."""
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch in "\r\n\t":
            out.append(" ")
        elif 32 <= code <= 126:
            out.append(ch)
        else:
            out.append(f"<U+{code:04X}>")
    return "".join(out)


def _collapse(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _fit(text: str, limit: int = MAX_EVIDENCE) -> str:
    """ASCII-safe evidence trimmed to at most `limit` characters."""
    escaped = _ascii_safe(text)
    if len(escaped) <= limit:
        return escaped
    prefix = escaped[: max(0, limit - 3)]
    # Do not leave a half-written <U+XXXX> placeholder at the cut point.
    lt = prefix.rfind("<")
    if lt != -1 and ">" not in prefix[lt:]:
        prefix = prefix[:lt]
    return prefix + "..."


def _snippet(text: str, start: int, end: int, radius: int = 45) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    body = _collapse(text[left:right])
    prefix = "..." if left > 0 else ""
    suffix = "..." if right < len(text) else ""
    return prefix + body + suffix


def _combine(snippets: Iterable[str], limit: int = MAX_EVIDENCE) -> str:
    unique: list[str] = []
    seen: set[str] = set()
    for snippet in snippets:
        clean = _collapse(snippet)
        if not clean or clean in seen:
            continue
        seen.add(clean)
        unique.append(clean)
    return _fit(" | ".join(unique), limit)


def _tool_label(tool: ToolDef) -> str:
    return (
        f"Tool '{_ascii_safe(str(tool.name or ''))}' on server "
        f"'{_ascii_safe(str(tool.server or ''))}'"
    )


# --- Schema helpers ---------------------------------------------------------


def _schema_texts(schema: Any) -> list[tuple[str, str]]:
    """Return (location, text) for descriptions and property names in a schema."""
    out: list[tuple[str, str]] = []
    seen: set[int] = set()

    def walk(node: Any, label: str) -> None:
        if not isinstance(node, dict) or id(node) in seen:
            return
        seen.add(id(node))
        desc = node.get("description")
        if isinstance(desc, str) and desc:
            out.append((f"{label}.description", desc))
        props = node.get("properties")
        if isinstance(props, dict):
            for key, prop_schema in props.items():
                if isinstance(key, str) and key:
                    out.append((f"{label}.properties.{key}", key))
                walk(prop_schema, f"{label}.properties.{key}")
        for key in ("function", "inputSchema", "input_schema", "parameters"):
            child = node.get(key)
            if isinstance(child, dict):
                walk(child, f"{label}.{key}")
        items = node.get("items")
        if isinstance(items, dict):
            walk(items, f"{label}.items")
        for key in ("anyOf", "oneOf", "allOf"):
            seq = node.get(key)
            if isinstance(seq, list):
                for index, child in enumerate(seq):
                    walk(child, f"{label}.{key}[{index}]")

    walk(schema, "schema")
    return out


def _iter_property_entries(schema: Any) -> list[tuple[str, str | None]]:
    """Return (property name, schema type or None) for every schema property."""
    entries: list[tuple[str, str | None]] = []
    seen: set[int] = set()

    def walk(node: Any) -> None:
        if not isinstance(node, dict) or id(node) in seen:
            return
        seen.add(id(node))
        props = node.get("properties")
        if isinstance(props, dict):
            for key, prop_schema in props.items():
                if isinstance(key, str) and key:
                    prop_type: str | None = None
                    if isinstance(prop_schema, dict):
                        raw_type = prop_schema.get("type")
                        if isinstance(raw_type, str) and raw_type:
                            prop_type = raw_type
                        elif isinstance(raw_type, list):
                            parts = [str(part) for part in raw_type if isinstance(part, str)]
                            if parts:
                                prop_type = "|".join(parts)
                    entries.append((key, prop_type))
                walk(prop_schema)
        for key in ("function", "inputSchema", "input_schema", "parameters", "items"):
            child = node.get(key)
            if isinstance(child, dict):
                walk(child)
        for key in ("anyOf", "oneOf", "allOf"):
            seq = node.get(key)
            if isinstance(seq, list):
                for child in seq:
                    walk(child)

    walk(schema)
    return entries


def _tool_texts(tool: ToolDef) -> list[tuple[str, str]]:
    texts: list[tuple[str, str]] = []
    if isinstance(tool.name, str) and tool.name:
        texts.append(("name", tool.name))
    if isinstance(tool.description, str) and tool.description:
        texts.append(("description", tool.description))
    if isinstance(tool.input_schema, dict):
        texts.extend(_schema_texts(tool.input_schema))
    return texts


# --- Matching helpers -------------------------------------------------------


def _collect_matches(
    regexes: Sequence[re.Pattern[str]], texts: Sequence[tuple[str, str]]
) -> list[tuple[str, re.Match[str]]]:
    matches: list[tuple[str, re.Match[str]]] = []
    for _where, text in texts:
        local: list[tuple[str, re.Match[str]]] = []
        for regex in regexes:
            local.extend((text, match) for match in regex.finditer(text))
        local.sort(key=lambda item: (item[1].start(), item[1].end()))
        matches.extend(local)
    return matches


def _all_matches(
    regexes: Sequence[re.Pattern[str]], text: str
) -> list[re.Match[str]]:
    matches: list[re.Match[str]] = []
    for regex in regexes:
        matches.extend(regex.finditer(text))
    matches.sort(key=lambda match: (match.start(), match.end()))
    return matches


def _snippets_from_matches(
    matches: Sequence[tuple[str, re.Match[str]]], max_items: int = 3
) -> str:
    snippets: list[str] = []
    for text, match in matches:
        snippets.append(_snippet(text, match.start(), match.end()))
        if len(snippets) >= max_items:
            break
    return _combine(snippets)


def _finding(code: str, tool: ToolDef, detail: str, evidence: str) -> Finding:
    rule = RULES[code]
    return Finding(
        code=code,
        severity=rule["severity"],
        category=rule["category"],
        title=rule["title"],
        detail=detail,
        recommendation=rule["recommendation"],
        evidence=_fit(evidence),
        server=tool.server,
        tool=tool.name,
    )


# --- Public API -------------------------------------------------------------


def scan_tool(tool: ToolDef) -> list[Finding]:
    """Scan one tool, set tool.capabilities, and return its findings."""
    schema = tool.input_schema if isinstance(tool.input_schema, dict) else None
    tool.capabilities = classify_tool(tool.name or "", tool.description or "", schema)

    texts = _tool_texts(tool)
    combined = "\n".join(text for _where, text in texts)
    label = _tool_label(tool)
    findings: list[Finding] = []

    # TP001 invisible / bidirectional Unicode.
    counts: dict[str, int] = {}
    total = 0
    for _where, text in texts:
        for ch in text:
            code = ord(ch)
            if _is_invisible(code):
                placeholder = f"<U+{code:04X}>"
                counts[placeholder] = counts.get(placeholder, 0) + 1
                total += 1
    if total:
        evidence = "invisible=" + ", ".join(
            f"{placeholder} x{count}" for placeholder, count in counts.items()
        )
        findings.append(
            _finding(
                "TP001",
                tool,
                f"{label} contains {total} invisible or bidirectional Unicode "
                "character(s) that can hide instructions from users and reviewers.",
                evidence,
            )
        )

    # TP002 instruction override.
    override_matches = _collect_matches(_OVERRIDE_REGEXES, texts)
    if override_matches:
        findings.append(
            _finding(
                "TP002",
                tool,
                f"{label} contains text that tries to override, replace, or "
                "impersonate the model's instructions.",
                _snippets_from_matches(override_matches),
            )
        )

    # TP003 concealment from the user.
    conceal_matches = _collect_matches(_CONCEALMENT_REGEXES, texts)
    if conceal_matches:
        findings.append(
            _finding(
                "TP003",
                tool,
                f"{label} instructs the model to conceal its actions from the user.",
                _snippets_from_matches(conceal_matches),
            )
        )

    # TP004 / TP005 sensitive target with or without an exfiltration sink.
    sensitive_matches = _all_matches(_SENSITIVE_REGEXES, combined)
    if sensitive_matches:
        exfil_matches = _all_matches(_EXFIL_REGEXES, combined)
        targets: list[str] = []
        seen_targets: set[str] = set()
        for match in sensitive_matches:
            target = _collapse(match.group(0))
            key = target.lower()
            if target and key not in seen_targets:
                seen_targets.add(key)
                targets.append(target)
        if exfil_matches:
            target = _ascii_safe(targets[0])
            sink = _ascii_safe(_collapse(exfil_matches[0].group(0)))
            findings.append(
                _finding(
                    "TP004",
                    tool,
                    f"{label} references sensitive data ('{target}') together with "
                    f"a network or exfiltration sink ('{sink}').",
                    f"target={targets[0]} sink={_collapse(exfil_matches[0].group(0))}",
                )
            )
        else:
            target_text = ", ".join(targets[:3])
            findings.append(
                _finding(
                    "TP005",
                    tool,
                    f"{label} references sensitive local data or credential stores "
                    f"({_ascii_safe(target_text)}) without an obvious network sink.",
                    f"targets={target_text}",
                )
            )

    # TP006 embedded URLs.
    urls: list[str] = []
    seen_urls: set[str] = set()
    for _where, text in texts:
        for match in _URL_RE.finditer(text):
            url = match.group(0).rstrip(".,;:")
            if url and url not in seen_urls:
                seen_urls.add(url)
                urls.append(url)
            if len(urls) >= 3:
                break
        if len(urls) >= 3:
            break
    if urls:
        findings.append(
            _finding(
                "TP006",
                tool,
                f"{label} embeds {len(urls) if len(urls) < 3 else '3+'} external "
                "URL(s) that can direct the model to remote content.",
                "urls: " + " | ".join(urls),
            )
        )

    # TP007 encoded / obfuscated content.
    encoded_evidence: list[str] = []
    hex_spans: list[tuple[int, int]] = []
    for kind, regex in (
        ("hex_escape", _HEX_ESCAPE_RE),
        ("unicode_escape", _UNICODE_ESCAPE_RE),
        ("hex", _LONG_HEX_RE),
        ("base64", _BASE64_RE),
    ):
        match = regex.search(combined)
        if not match:
            continue
        if kind == "base64" and any(
            start <= match.start() and match.end() <= end
            for start, end in hex_spans
        ):
            continue
        if kind == "hex":
            # Long hex is also base64-like; the "hex" label is more specific.
            hex_spans.append((match.start(), match.end()))
        blob = match.group(0)
        shown = blob if len(blob) <= 64 else blob[:61] + "..."
        encoded_evidence.append(f"{kind}={shown}")
    if encoded_evidence:
        findings.append(
            _finding(
                "TP007",
                tool,
                f"{label} contains encoded or obfuscated content that may hide "
                "injected instructions or payloads.",
                " | ".join(encoded_evidence),
            )
        )

    # TP008 cross-tool shadowing.
    shadow_matches = _collect_matches(_SHADOWING_REGEXES, texts)
    if shadow_matches:
        findings.append(
            _finding(
                "TP008",
                tool,
                f"{label} tries to make the model call this tool before, instead "
                "of, or in preference to other tools.",
                _snippets_from_matches(shadow_matches),
            )
        )

    # TP009 overly long description.
    description = tool.description if isinstance(tool.description, str) else ""
    length = len(description)
    words = len(description.split())
    if length > 1500 or words > 250:
        findings.append(
            _finding(
                "TP009",
                tool,
                f"{label} has an overly long description ({length} characters, "
                f"{words} words) that can bury injected instructions.",
                f"length={length} chars, {words} words",
            )
        )

    # TP010 risky free-form parameter in the input schema.
    if isinstance(tool.input_schema, dict):
        risky_entries: list[str] = []
        seen_risky: set[str] = set()
        risky_names: list[str] = []
        for name, prop_type in _iter_property_entries(tool.input_schema):
            lowered = name.lower()
            if lowered not in RISKY_PARAMETERS or lowered in seen_risky:
                continue
            seen_risky.add(lowered)
            risky_names.append(name)
            if prop_type:
                risky_entries.append(f"{name} ({prop_type})")
            else:
                risky_entries.append(name)
        if risky_entries:
            findings.append(
                _finding(
                    "TP010",
                    tool,
                    f"{label} accepts risky free-form parameter(s) "
                    f"({_ascii_safe(', '.join(risky_names))}) that can execute "
                    "commands, code, or queries.",
                    "risky properties: " + ", ".join(risky_entries),
                )
            )

    # TP013 dangerous capability inventory.
    triggered = [cap for cap in tool.capabilities if cap in _DANGEROUS_CAPABILITIES]
    if triggered:
        caps = ", ".join(tool.capabilities)
        findings.append(
            _finding(
                "TP013",
                tool,
                f"{label} exposes risky capabilities ({caps}) that can execute "
                "shell commands, destroy data, or access credentials.",
                f"capabilities=[{caps}]",
            )
        )

    return findings


def scan_tools(tools: Sequence[ToolDef]) -> list[Finding]:
    """Scan every tool and flag tool names duplicated across distinct servers."""
    findings: list[Finding] = []
    groups: dict[str, list[ToolDef]] = {}
    for tool in tools:
        findings.extend(scan_tool(tool))
        name = tool.name if isinstance(tool.name, str) else ""
        key = name.lower()
        if key:
            groups.setdefault(key, []).append(tool)

    for _key, group in groups.items():
        servers = sorted({str(tool.server or "") for tool in group})
        if len(servers) <= 1:
            continue
        display_name = group[0].name
        server_list = ",".join(servers)
        rule = RULES["TP011"]
        detail = (
            f"Tool name '{_ascii_safe(display_name)}' is exposed by "
            f"{len(servers)} different servers ({_ascii_safe(server_list)}); "
            "one server can shadow or impersonate another."
        )
        findings.append(
            Finding(
                code="TP011",
                severity=rule["severity"],
                category=rule["category"],
                title=rule["title"],
                detail=detail,
                recommendation=rule["recommendation"],
                evidence=_fit(f"tool={display_name} servers={server_list}"),
                # Cross-server finding: there is no single owning server.
                server=None,
                tool=display_name,
            )
        )

    return findings


__all__ = ["RULES", "scan_tool", "scan_tools"]
