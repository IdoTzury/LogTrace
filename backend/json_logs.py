"""JSON log support: maps structured records onto text the detection rules understand."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from backend.windows_events import WindowsEvent, from_json

MAX_DEPTH = 6

# Field names are compared in lower case; nested keys are joined with dots.
_TIME_KEYS = (
    "timestamp", "@timestamp", "time", "ts", "datetime", "date", "eventtime",
    "time_iso8601", "time_local", "__realtime_timestamp",
)
_IP_KEYS = (
    "client_ip", "clientip", "client.ip", "remote_addr", "remote_ip", "remoteip", "source_ip",
    "source.ip", "src_ip", "sourceipaddress", "httprequest.remoteip", "request.remote_ip",
    "request.client_ip", "ip",
)
_METHOD_KEYS = (
    "method", "request_method", "http_method", "http.request.method", "request.method",
    "httprequest.requestmethod",
)
_URL_KEYS = (
    "request_uri", "uri", "url", "path", "url.original", "url.path", "request.uri", "request.url",
    "httprequest.requesturl",
)
_STATUS_KEYS = (
    "status", "status_code", "statuscode", "http.response.status_code", "response.status",
    "response.status_code", "httprequest.status",
)
_USER_KEYS = ("user", "username", "user.name", "user_name", "useridentity.username")
_AGENT_KEYS = ("user_agent", "http_user_agent", "useragent", "user_agent.original", "httprequest.useragent")
_MESSAGE_KEYS = ("message", "msg", "log", "event.original")
# Keys that wrap a list of records, such as CloudTrail's "Records".
_LIST_KEYS = ("records", "events", "logs", "entries", "items")

_REQUEST_LINE_RE = re.compile(r"([A-Z]{3,8}) (\S.*?)(?: HTTP/[\d.]+)?")


@dataclass(frozen=True)
class Record:
    text: str
    ip: str | None = None
    user: str | None = None
    windows: WindowsEvent | None = None
    agent: str | None = None


def expand_json(text: str) -> str:
    """Turn a whole-file JSON document into one record per line; leave other text alone."""
    if not text.lstrip().startswith(("{", "[")):
        return text
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return text  # JSON Lines, or not JSON at all
    records = [document]
    if isinstance(document, list):
        records = document
    elif isinstance(document, dict):
        for key, value in document.items():
            if key.lower() in _LIST_KEYS and isinstance(value, list):
                records = value
                break
    return "\n".join(json.dumps(record, ensure_ascii=False) for record in records)


def parse_record(line: str) -> Record | None:
    """Convert one JSON log line, or return None if it isn't a JSON object."""
    data = _load_object(line)
    if data is None:
        return None
    windows = from_json(data)
    if windows is not None:
        return Record(text=windows.time, ip=windows.ip, windows=windows)
    fields = _flatten(data)

    # Container runtimes wrap the application's own JSON in a string field.
    for key in _MESSAGE_KEYS:
        inner = _load_object(fields.get(key))
        if inner is not None:
            del fields[key]
            fields.update(_flatten(inner))
            break

    def take(keys: tuple[str, ...]) -> str:
        for key in keys:
            value = fields.get(key)
            if value not in (None, ""):
                del fields[key]
                return str(value)
        return ""

    when = _format_time(take(_TIME_KEYS))
    ip, user, message = take(_IP_KEYS), take(_USER_KEYS), take(_MESSAGE_KEYS)

    request = _REQUEST_LINE_RE.fullmatch(str(fields.get("request") or ""))
    if request:
        del fields["request"]
        method, url = request.groups()
    else:
        method, url = take(_METHOD_KEYS).upper(), take(_URL_KEYS)
    status = take(_STATUS_KEYS)

    # Only read here: it must stay in the searchable text below.
    agent = next((str(fields[key]) for key in _AGENT_KEYS if fields.get(key)), None)
    is_http = bool(re.fullmatch(r"[A-Z]{3,8}", method) and url and re.fullmatch(r"\d{3}", status))
    parts = [when]
    if is_http:
        target = re.sub(r"^https?://[^/?#]*", "", url) or "/"
        target = target.replace("\\", "\\\\").replace('"', '\\"')
        parts.append(f'"{method} {target}" {status}')
    else:
        parts += [ip, method, url, status]
    parts.append(message)
    # Keep every other field searchable, e.g. user agents, commands and error details.
    parts += [f"{key.rsplit('.', 1)[-1]}={value}" for key, value in fields.items()]

    return Record(
        text=re.sub(r"\s+", " ", " ".join(p for p in parts if p)),
        # For web requests, never guess the source from other fields an attacker controls.
        ip=ip or ("N/A" if is_http else None),
        user=user or None,
        agent=agent,
    )


def _load_object(value: Any) -> dict | None:
    if not isinstance(value, str) or not value.lstrip().startswith("{"):
        return None
    try:
        data = json.loads(value)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _flatten(data: Any, prefix: str = "", depth: int = 0) -> dict[str, Any]:
    if depth < MAX_DEPTH and isinstance(data, (dict, list)):
        items = data.items() if isinstance(data, dict) else enumerate(data)
        flat: dict[str, Any] = {}
        for key, value in items:
            flat.update(_flatten(value, f"{prefix}.{key}" if prefix else str(key), depth + 1))
        return flat
    return {prefix.lower(): data}


def _format_time(value: str) -> str:
    """Convert Unix times (seconds to nanoseconds) to ISO; return other formats unchanged."""
    if not re.fullmatch(r"\d{10,19}(\.\d+)?", value):
        return value
    seconds = float(value)
    while seconds >= 1e11:
        seconds /= 1000
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
