"""Reading Authentication-Results headers (RFC 8601) written by the mail servers.

These are OBSERVED results produced by the receiving server (OpenDKIM,
OpenDMARC). Nothing here evaluates SPF, DKIM or DMARC locally.

A sender can forge an Authentication-Results header, so each header is marked
as trusted only if its authserv-id is one of our own mail servers.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from email import message_from_bytes, policy
from email.message import Message
from pathlib import Path
from typing import Any

_PAIR_RE = re.compile(r'([A-Za-z0-9_.\-/]+)\s*=\s*("(?:[^"\\]|\\.)*"|[^\s;]+)')
SOURCE_LABEL = "observed: Authentication-Results header written by the mail server"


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


def format_summary(headers: list[AuthResultsHeader], trusted_ids: frozenset[str]) -> list[str]:
    if not headers:
        return ["  Authentication-Results: nema zaglavlja (poslužitelj nije zapisao rezultate provjere)"]
    lines = []
    for header in headers:
        trust = "pouzdano" if header.authserv_id in trusted_ids else "NEPOUZDANO – authserv-id nije naš poslužitelj"
        lines.append(f"  Authentication-Results od {header.authserv_id or '(nepoznato)'} [{trust}]")
        if not header.results:
            lines.append("    (nema rezultata)")
        for item in header.results:
            props = " ".join(f"{key}={value}" for key, value in item.properties.items())
            reason = f' reason="{item.reason}"' if item.reason else ""
            lines.append(f"    {item.method}={item.result} {props}{reason}".rstrip())
    return lines


def message_record(
    message: Message,
    headers: list[AuthResultsHeader],
    trusted_ids: frozenset[str],
    **context: Any,
) -> dict[str, Any]:
    """JSON-serialisable record of one message's observed results. Contains no credentials."""
    return {
        "source": SOURCE_LABEL,
        "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        **context,
        "message": {
            "from": str(message.get("From", "")),
            "to": str(message.get("To", "")),
            "subject": str(message.get("Subject", "")),
            "date": str(message.get("Date", "")),
            "message_id": str(message.get("Message-ID", "")),
            "return_path": str(message.get("Return-Path", "")),
        },
        "authentication_results": [
            {
                "authserv_id": header.authserv_id,
                "trusted": header.authserv_id in trusted_ids,
                "results": [
                    {
                        "method": item.method,
                        "result": item.result,
                        "properties": item.properties,
                        "reason": item.reason,
                    }
                    for item in header.results
                ],
                "raw": header.raw,
            }
            for header in headers
        ],
    }


def save_record(results_dir: Path, record: dict[str, Any], name_hint: str) -> Path:
    results_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_hint = re.sub(r"[^A-Za-z0-9_.-]", "_", name_hint)
    path = results_dir / f"{stamp}_{safe_hint}.json"
    path.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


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
