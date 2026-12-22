"""Counts the most common addresses, users, URLs and so on across a whole log."""

from __future__ import annotations

import re
from collections import Counter

from backend.detection import (
    ACCEPTED_RE,
    FAILURE_KINDS,
    USER_RE,
    Clock,
    extract_ip,
    login_source,
    match_request,
)
from backend.json_logs import parse_record

TOP = 10
MAX_VALUE_CHARS = 200

# In these events the "target user" is a group, such as Administrators.
_GROUP_EVENTS = frozenset({*range(4727, 4736), 4737, *range(4754, 4759), 4764, 4799})
_PROTOCOL_RE = re.compile(r" HTTP/[\d.]+$")
# The last quoted field of the "combined" access log format.
_AGENT_RE = re.compile(r'" "((?:[^"\\]|\\.)*)"\s*$')


def summarize(text: str) -> dict:
    counters = {
        name: Counter()
        for name in ("Source addresses", "Users", "URLs", "Status codes", "User agents", "Windows event IDs")
    }
    clock = Clock()
    first = last = None  # (sortable time, time as written)

    def count(name: str, value: str | None) -> None:
        if value and value not in ("-", "N/A"):
            counters[name][value[:MAX_VALUE_CHARS]] += 1

    for raw in text.splitlines():
        record = parse_record(raw)
        line = record.text if record else raw
        written, when = clock.parse(line)
        if when:
            first = min(first or (when, written), (when, written))
            last = max(last or (when, written), (when, written))

        if record and record.windows:
            event = record.windows
            count("Windows event IDs", str(event.id))
            count("Source addresses", event.ip)
            target = "" if event.id in _GROUP_EVENTS else event.get("TargetUserName")
            count("Users", target or event.get("SubjectUserName"))
            continue

        request = match_request(line)
        if request:
            count("URLs", _PROTOCOL_RE.sub("", request["target"]).split("?")[0])
            count("Status codes", request["status"])
            agent = _AGENT_RE.search(raw) if not record else None
            count("User agents", record.agent if record else agent and agent[1])
            count("Users", record.user if record else None)
            count("Source addresses", record.ip if record else extract_ip(line))
            continue

        is_login = ACCEPTED_RE.search(line) or any(p.search(line) for _, p in FAILURE_KINDS)
        user = USER_RE.search(line) if is_login else None
        count("Users", (record.user if record else None) or (user and user["user"]))
        source = login_source(line) if is_login else None
        count("Source addresses", (record.ip if record else None) or source or extract_ip(line))

    return {
        "first_time": first[1] if first else "",
        "last_time": last[1] if last else "",
        "fields": [
            {
                "name": name,
                "unique": len(counter),
                "top": [{"value": v, "count": n} for v, n in counter.most_common(TOP)],
            }
            for name, counter in counters.items() if counter
        ],
    }
