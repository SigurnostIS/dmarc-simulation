"""Reading Authentication-Results headers (RFC 8601) written by the mail servers.

These are OBSERVED results produced by the receiving server (OpenDKIM,
OpenDMARC). Nothing here evaluates SPF, DKIM or DMARC locally.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from email import message_from_bytes, policy
from email.message import Message

_PAIR_RE = re.compile(r'([A-Za-z0-9_.\-/]+)\s*=\s*("(?:[^"\\]|\\.)*"|[^\s;]+)')


@dataclass(frozen=True)
class AuthResult:
    method: str
    result: str
    properties: dict[str, str]
    reason: str | None


@dataclass(frozen=True)
class AuthResultsHeader:
    authserv_id: str
    results: tuple[AuthResult, ...]
    raw: str


def parse_header(value: str) -> AuthResultsHeader:
    unfolded = " ".join(str(value).split())
    parts = _split_outside_quotes(_strip_comments(unfolded), ";")

    first = parts[0].split() if parts else []
    authserv_id = first[0].lower() if first else ""

    results = []
    for part in parts[1:]:
        pairs = _PAIR_RE.findall(part)
        if not pairs:
            continue  # e.g. "none"
        (method_token, result_value), *rest = pairs
        properties: dict[str, str] = {}
        reason = None
        for key, raw_value in rest:
            value_text = _unquote(raw_value)
            if key.lower() == "reason":
                reason = value_text
            else:
                properties[key.lower()] = value_text
        results.append(AuthResult(
            method=method_token.split("/")[0].lower(),
            result=_unquote(result_value).lower(),
            properties=properties,
            reason=reason,
        ))
    return AuthResultsHeader(authserv_id, tuple(results), unfolded)


def parse_message(message: Message) -> list[AuthResultsHeader]:
    return [parse_header(str(value)) for value in message.get_all("Authentication-Results") or []]


def parse_raw_message(raw: bytes) -> Message:
    return message_from_bytes(raw, policy=policy.default)


def _strip_comments(text: str) -> str:
    """Remove (possibly nested) RFC 5322 comments, leaving quoted strings intact."""
    out = []
    depth = 0
    in_quotes = False
    escaped = False
    for char in text:
        if escaped:
            if depth == 0:
                out.append(char)
            escaped = False
            continue
        if char == "\\":
            escaped = True
            if depth == 0:
                out.append(char)
            continue
        if in_quotes:
            out.append(char)
            if char == '"':
                in_quotes = False
            continue
        if char == '"' and depth == 0:
            in_quotes = True
            out.append(char)
        elif char == "(":
            depth += 1
        elif char == ")" and depth > 0:
            depth -= 1
        elif depth == 0:
            out.append(char)
    return "".join(out)


def _split_outside_quotes(text: str, separator: str) -> list[str]:
    parts, current, in_quotes, escaped = [], [], False, False
    for char in text:
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            in_quotes = not in_quotes
        elif char == separator and not in_quotes:
            parts.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    parts.append("".join(current).strip())
    return parts


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return re.sub(r"\\(.)", r"\1", value[1:-1])
    return value
