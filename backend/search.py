"""Keeps recently analyzed logs in memory and searches them."""

from __future__ import annotations

import re
import secrets
from collections import OrderedDict
from threading import Lock

MAX_LOGS = 3
PAGE_SIZE = 200
MAX_LINE_CHARS = 2_000

_TERM_RE = re.compile(r'(-?)(?:"([^"]+)"|(\S+))')
_logs: OrderedDict[str, str] = OrderedDict()
_lock = Lock()


def remember(text: str) -> str:
    """Store a log until newer ones replace it. The random ID is needed to search it."""
    log_id = secrets.token_urlsafe(16)
    with _lock:
        _logs[log_id] = text
        while len(_logs) > MAX_LOGS:
            _logs.popitem(last=False)
    return log_id


def search(log_id: str, query: str, offset: int = 0) -> dict | None:
    """Find lines with every term. "Quotes" keep words together and -term excludes."""
    with _lock:
        text = _logs.get(log_id)
    if text is None:
        return None
    wanted, unwanted = [], []
    for minus, phrase, word in _TERM_RE.findall(query.lower()):
        (unwanted if minus else wanted).append(phrase or word)

    total, matches = 0, []
    for number, line in enumerate(text.splitlines(), 1):
        lowered = line.lower()
        if all(t in lowered for t in wanted) and not any(t in lowered for t in unwanted):
            if offset <= total < offset + PAGE_SIZE and line.strip():
                matches.append({"line": number, "text": line[:MAX_LINE_CHARS]})
            total += bool(line.strip())
    return {"total": total, "offset": offset, "matches": matches}
