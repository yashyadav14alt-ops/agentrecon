"""Keyword-based capability classification for agent tools."""

from __future__ import annotations

import re
from typing import Any

CAPABILITY_TAGS: tuple[str, ...] = (
    "shell",
    "filesystem-read",
    "filesystem-write",
    "network",
    "database",
    "destructive",
    "credentials",
    "communications",
    "finance",
    "browser",
    "code",
)

RISKY_CAPABILITIES: frozenset[str] = frozenset(
    {
        "shell",
        "destructive",
        "filesystem-write",
        "credentials",
        "finance",
        "database",
    }
)

# Keyword patterns written against normalized text (see _normalize): camelCase
# is split into words and the whole string is lowercased. Lookarounds treat a
# match as a word-ish token so that e.g. "payload" does not match "pay" and
# "dropdown" does not match "drop".
_CAPABILITY_PATTERNS: dict[str, tuple[str, ...]] = {
    "shell": (
        r"shell",
        r"bash",
        r"zsh",
        r"terminal",
        r"exec(?:ute)?",
        r"run[_ -]?command",
        r"subprocess",
        r"powershell",
        r"cmd\.exe",
        r"command",
    ),
    "filesystem-read": (
        r"read[_ -]?files?",
        r"list[_ -]?(?:dir(?:ectory)?|files?)",
        r"search[_ -]?files?",
        r"glob",
        r"grep",
        r"cat[_ -]?files?",
    ),
    "filesystem-write": (
        r"(?:over)?write",
        r"delete",
        r"remove",
        r"move",
        r"rename",
        r"mkdir",
        r"create[_ -]?file",
        r"edit[_ -]?file",
        r"patch",
    ),
    "network": (
        r"https?",
        r"fetch",
        r"curl",
        r"url",
        r"webhook",
        r"upload",
        r"download",
        r"request",
        r"browse",
        r"scrape",
    ),
    "database": (
        r"sql",
        r"(?:run|execute|exec|raw|sql)[_ -]?quer(?:y|ies)",
        r"database",
        r"postgres(?:ql)?",
        r"mysql",
        r"sqlite3?",
        r"mongo(?:db)?",
        r"tables?",
        r"db",
    ),
    "destructive": (
        r"delete",
        r"drop",
        r"truncate",
        r"wipe",
        r"purge",
        r"destroy",
        r"kill",
        r"shutdown",
        r"format[_ -]?disk",
        r"remove[_ -]?(?:all|file|dir)",
    ),
    "credentials": (
        r"credentials?",
        r"secrets?",
        r"tokens?",
        r"passwords?",
        r"api[_ -]?key",
        r"keychain",
        r"vault",
        r"env(?:ironment)?[_ -]?var(?:iable)?s?",
        r"dotenv",
    ),
    "communications": (
        r"emails?",
        r"mail",
        r"slack",
        r"sms",
        r"whatsapp",
        r"telegram",
        r"messages?",
        r"notify",
        r"tweet",
        r"post[_ -]?to",
    ),
    "finance": (
        r"payments?",
        r"pay",
        r"transfer",
        r"trade",
        r"orders?",
        r"purchase",
        r"invoice",
        r"refund",
        r"wallet",
        r"bank(?:ing)?",
    ),
    "browser": (
        r"browser",
        r"navigate",
        r"click",
        r"screenshot",
        r"headless",
        r"playwright",
        r"puppeteer",
        r"selenium",
        r"(?:open|web)[_ -]?pages?",
    ),
    "code": (
        r"eval",
        r"execute[_ -]?code",
        r"run[_ -]?code",
        r"python",
        r"javascript",
        r"compile",
    ),
}


def _compile_tag(patterns: tuple[str, ...]) -> re.Pattern[str]:
    body = "|".join(patterns)
    return re.compile(r"(?<![a-z0-9])(?:" + body + r")(?![a-z0-9])")


_TAG_REGEXES: dict[str, re.Pattern[str]] = {
    tag: _compile_tag(patterns) for tag, patterns in _CAPABILITY_PATTERNS.items()
}


def _normalize(text: str) -> str:
    """Split camelCase boundaries and lowercase so word boundaries work."""
    text = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", text)
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return text.lower()


def _schema_texts(schema: Any) -> list[str]:
    """Collect property names and descriptions from an input schema."""
    texts: list[str] = []
    seen: set[int] = set()

    def walk(node: Any) -> None:
        if not isinstance(node, dict) or id(node) in seen:
            return
        seen.add(id(node))
        desc = node.get("description")
        if isinstance(desc, str) and desc:
            texts.append(desc)
        props = node.get("properties")
        if isinstance(props, dict):
            for key, prop_schema in props.items():
                if isinstance(key, str) and key:
                    texts.append(key)
                walk(prop_schema)
        for key in ("function", "inputSchema", "input_schema", "parameters"):
            child = node.get(key)
            if isinstance(child, dict):
                walk(child)
        items = node.get("items")
        if isinstance(items, dict):
            walk(items)
        for key in ("anyOf", "oneOf", "allOf"):
            seq = node.get(key)
            if isinstance(seq, list):
                for child in seq:
                    walk(child)

    walk(schema)
    return texts


def classify_tool(
    name: str,
    description: str = "",
    input_schema: dict[str, Any] | None = None,
) -> list[str]:
    """Return sorted capability tags detected in a tool's name, description and schema."""
    pieces: list[str] = [str(name or ""), str(description or "")]
    if isinstance(input_schema, dict):
        pieces.extend(_schema_texts(input_schema))
    text = _normalize(" ".join(pieces))
    return sorted(tag for tag in CAPABILITY_TAGS if _TAG_REGEXES[tag].search(text))


__all__ = ["CAPABILITY_TAGS", "RISKY_CAPABILITIES", "classify_tool"]
