"""Rule-based detection: turns raw log lines into a correlated incident timeline.

Works in two passes. Each line is first turned into a finding (attack pattern, failed
login, successful login, ...). Repeated findings from one source are then grouped into a
single event, and logins that succeed after repeated failures are flagged as a compromise.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote_plus

from backend.flags import reveal
from backend.json_logs import parse_record
from backend.security import MAX_DECODED_CHARS, MAX_DECODED_ITEMS
from backend.windows_events import (
    INTERACTIVE_LOGONS,
    WindowsEvent,
    find,
    is_machine_account,
    is_public,
)

BURST_GAP = timedelta(minutes=30)
BRUTE_FORCE_THRESHOLD = 5
COMPROMISE_THRESHOLD = 3
MAX_EVIDENCE_LINES = 3
MAX_EVIDENCE_CHARS = 500

SEVERITY_RANK = {"Info": 0, "Warning": 1, "Critical": 2}

# --- Field extraction -------------------------------------------------------

_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?![\w:])")
_TS_RE = re.compile(
    r"(?P<apache>\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2})(?P<apache_tz>\s[+-]\d{4})?"
    r"|(?P<iso>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2})(?:[.,]\d+)?(?P<iso_tz>Z|[+-]\d{2}:?\d{2})?"
    r"|(?P<syslog>\b[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)
_HTTP_RE = re.compile(
    # Quotes inside a request are backslash-escaped, which keeps this match linear.
    r'"(?P<method>[A-Z]{3,8}) (?P<target>(?:[^"\\]|\\.)*)" (?P<status>\d{3})\b'
)
_HTTP_START_RE = re.compile(r'"[A-Z]{3,8} ')
# Start of an Apache or nginx access log line: client, identity, user, [time].
_ACCESS_LOG_RE = re.compile(r"\S+ \S+ [^\[\"]{1,200}\[\d{2}/[A-Za-z]{3}/\d{4}:")
_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_FROM_RE = re.compile(r"\bfrom ([0-9A-Fa-f:.]+)(?![\w.:])")
_RHOST_RE = re.compile(r"\brhost=([0-9A-Fa-f:.]+)")
USER_RE = re.compile(
    r"(?:for (?:invalid user )?|invalid user |\buser=)(?P<user>[\w.@$-]+)", re.I
)


def extract_ip(line: str) -> str:
    for pattern in (_IPV4_RE, _IPV6_RE):
        for match in pattern.finditer(line):
            try:
                ipaddress.ip_address(match.group(0))
            except ValueError:
                continue
            return match.group(0)
    return "N/A"


def match_request(line: str) -> re.Match | None:
    """Match the first quoted request only.

    Trying every quote would take quadratic time on a line full of them, and would let a
    later field, such as the user agent, pose as the request.
    """
    start = _HTTP_START_RE.search(line)
    return _HTTP_RE.match(line, start.start()) if start else None


def login_source(line: str) -> str | None:
    """Source address of a login message.

    The user name comes from the attacker and may itself contain "from 8.8.8.8". The real
    address is written after it, so the last "from" is the one to trust.
    """
    rhost = _RHOST_RE.search(line)
    for candidate in ([rhost[1]] if rhost else _FROM_RE.findall(line)[::-1]):
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return None


class Clock:
    """Parses timestamps in log order.

    Syslog lines carry no year, so each one gets the year that puts it closest to the
    previous timestamp. This keeps a Dec 31 -> Jan 1 rollover in the right order.
    """

    def __init__(self) -> None:
        self.last: datetime | None = None

    def parse(self, text: str) -> tuple[str, datetime | None]:
        """Return (timestamp as written, sortable UTC time or None)."""
        match = _TS_RE.search(text)
        if not match:
            return "N/A", None
        kind = "apache" if match["apache"] else "iso" if match["iso"] else "syslog"
        raw = match[kind]
        try:
            if kind == "syslog":
                when = self._parse_syslog(raw)
            elif kind == "apache":
                when = datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S")
            else:
                when = datetime.fromisoformat(raw)
            offset = match[f"{kind}_tz"] if kind != "syslog" else None
            if offset and offset != "Z":
                zone = datetime.strptime(offset.strip(), "%z").tzinfo
                when = when.replace(tzinfo=zone).astimezone(timezone.utc).replace(tzinfo=None)
        except (ValueError, OverflowError):
            return raw, None
        self.last = when
        return raw, when

    def _parse_syslog(self, raw: str) -> datetime:
        # 2000 is a leap year, so "Feb 29" is valid when there is no other year to go on.
        base = self.last.year if self.last else 2000
        years = (base - 1, base, base + 1) if self.last else (base,)
        candidates = []
        for year in years:
            try:
                candidates.append(datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S"))
            except ValueError:
                continue
        if not candidates:
            raise ValueError(f"unparseable syslog timestamp: {raw}")
        if self.last is None:
            return candidates[0]
        return min(candidates, key=lambda c: abs(c - self.last))


def sort_events(events: list[dict]) -> list[dict]:
    """Sort events by timestamp; ones without a usable timestamp stay by their neighbour."""
    clock = Clock()
    keyed = []
    for event in events:
        _, when = clock.parse(str(event.get("timestamp") or ""))
        keyed.append((when or clock.last or datetime.min, event))
    return [event for _, event in sorted(keyed, key=lambda pair: pair[0])]


def cap_events(events: list[dict], limit: int) -> list[dict]:
    """Keep the most severe events when over the limit, preserving their order."""
    if len(events) <= limit:
        return events
    ranked = sorted(
        range(len(events)),
        key=lambda i: -SEVERITY_RANK.get(events[i]["severity"], 0),
    )
    return [events[i] for i in sorted(ranked[:limit])]


# --- Detection rules --------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    pattern: re.Pattern[str]
    severity: str
    title: str
    explanation: str
    # Second pattern that must also appear. Kept separate because "a.*b.*c" in one regex
    # gets extremely slow on long crafted lines.
    also: re.Pattern[str] | None = None

    def matches(self, text: str) -> bool:
        return bool(self.pattern.search(text)) and (
            self.also is None or bool(self.also.search(text))
        )


_FETCH_RE = re.compile(r"\b(wget|curl)\b", re.I)

# Checked against the whole (URL-decoded) line, in any log format.
_INJECTION_RULES = (
    Rule(
        re.compile(r"(union\s+(all\s+)?select|\bor\s+'?1'?\s*=\s*'?1|drop\s+table|'\s*--|;\s*--)", re.I),
        "Critical",
        "SQL injection attempt",
        "The payload matches common SQL injection patterns.",
    ),
    Rule(
        re.compile(r"(<script|javascript:|\bonerror\s*=|document\.cookie)", re.I),
        "Critical",
        "Cross-site scripting (XSS) attempt",
        "The request contains a script or event-handler payload.",
    ),
)

# Checked against the requested URL only.
_URL_RULES = (
    Rule(
        re.compile(r"(\.\.[/\\]|/etc/(passwd|shadow))", re.I),
        "Critical",
        "Path traversal attempt",
        "The request tries to read files outside the web root.",
    ),
    Rule(
        re.compile(r"(/\.(env|git)\b|backup\.sql|secrets\.ya?ml)", re.I),
        "Critical",
        "Sensitive file probe",
        "The request targets configuration, source control or backup files.",
    ),
    Rule(
        re.compile(r"(/wp-admin|/admin\b|/phpmyadmin)", re.I),
        "Warning",
        "Admin endpoint access",
        "The request targets an administration endpoint.",
    ),
)

# Checked against non-HTTP lines (sudo, auditd, shell history, ...).
_HOST_RULES = (
    Rule(
        re.compile(r"/etc/shadow", re.I),
        "Critical",
        "Credential file access",
        "The password hash file was referenced on the host.",
    ),
    Rule(
        _FETCH_RE,
        "Critical",
        "Suspicious remote download",
        "The host fetched a script or staged a file in a temporary directory.",
        also=re.compile(r"(/tmp/|/dev/shm/|\|\s*(ba)?sh\b|\.sh\b)", re.I),
    ),
    Rule(
        _FETCH_RE,
        "Warning",
        "Remote download",
        "The host fetched a remote file from the command line.",
        also=re.compile(r"(https?|ftp)://", re.I),
    ),
    Rule(
        re.compile(r"(chmod\s+(\+x|[0-7]?7[0-7]{2})\s+/(tmp|dev/shm)/|/(tmp|dev/shm)/\.|base64\s+(-d|--decode)\b)", re.I),
        "Critical",
        "Suspicious command execution",
        "The command pattern suggests a payload is being prepared or run.",
    ),
    Rule(
        re.compile(r"((\.\./){2,}|/etc/passwd)", re.I),
        "Warning",
        "Sensitive path reference",
        "The line references a system account file or a traversal path.",
    ),
)

# Not matched by pattern: applied to successful requests from a compromised source.
_POST_COMPROMISE = Rule(
    re.compile(r"(?!)"), "Critical", "Activity after suspected compromise", "Follow-up request."
)

FAILURE_KINDS = (
    ("password", re.compile(r"(failed password|login[ _=-]?fail(ed|ure)|failed[ _-]login)", re.I)),
    ("pam", re.compile(r"authentication failure", re.I)),
    ("user", re.compile(r"invalid user", re.I)),
)
ACCEPTED_RE = re.compile(r"\baccepted (?P<method>[\w/-]+) for (?P<user>\S+)", re.I)
_LOGIN_OK_RE = re.compile(
    r"(\blogin[ _-]?(success|succeeded)|login=success|\bsuccessful[ _-]login|\blogged in\b)", re.I
)
_LOGIN_PATH_RE = re.compile(r"(log-?in|sign-?in|auth|session|token)", re.I)


# --- Findings and grouping --------------------------------------------------


@dataclass
class Group:
    """One timeline event, possibly built from many log lines."""

    title: str
    severity: str
    explanation: str
    ip: str
    timestamp: str
    first: datetime
    last: datetime
    last_timestamp: str
    count: int = 0
    evidence: list[str] = field(default_factory=list)
    decoded: list[dict[str, str]] = field(default_factory=list)

    def add(self, line: str, timestamp: str, when: datetime) -> None:
        self.count += 1
        if when < self.first:
            self.first, self.timestamp = when, timestamp
        if when >= self.last:
            self.last, self.last_timestamp = when, timestamp
        if len(self.evidence) < MAX_EVIDENCE_LINES:
            self.evidence.append(line[:MAX_EVIDENCE_CHARS])
            # Decode the full line: long commands are cut off in the evidence.
            for item in reveal(line, MAX_DECODED_ITEMS, MAX_DECODED_CHARS):
                if item not in self.decoded and len(self.decoded) < MAX_DECODED_ITEMS:
                    self.decoded.append(item)

    def to_event(self) -> dict:
        parts = [self.explanation]
        if self.count > 1:
            parts.append(f"{self.count} matching lines, last at {self.last_timestamp}.")
        return {
            "timestamp": self.timestamp,
            "severity": self.severity,
            "source_ip": self.ip,
            "event_title": self.title,
            "description": " ".join(parts),
            "evidence": self.evidence,
            "decoded": self.decoded,
        }


@dataclass
class LoginFailures(Group):
    """A run of failed logins from one source."""

    kinds: dict[str, int] = field(default_factory=dict)
    users: list[str] = field(default_factory=list)

    @property
    def attempts(self) -> int:
        # One SSH attempt can log "Invalid user", a PAM failure and "Failed password",
        # so count each message type separately and use the largest.
        return max(self.kinds.values(), default=0)

    def finish(self) -> None:
        attempts = self.attempts
        if attempts >= BRUTE_FORCE_THRESHOLD:
            self.title, self.severity = "Brute-force login attempts", "Critical"
        elif attempts >= COMPROMISE_THRESHOLD:
            self.title, self.severity = "Repeated failed logins", "Warning"
        else:
            self.title, self.severity = "Failed login", "Info"
        self.explanation = f"{attempts} failed login attempt{'s' if attempts != 1 else ''}"
        if self.users:
            shown = ", ".join(self.users[:5]) + (", ..." if len(self.users) > 5 else "")
            self.explanation += f" against: {shown}"
        self.explanation += "."


class Scanner:
    def __init__(self) -> None:
        self.clock = Clock()
        self.groups: list[Group] = []
        self.open: dict[tuple, Group] = {}
        self.compromised: dict[str, str] = {}
        self.compromised_users: set[str] = set()  # Windows accounts only
        self.user: str | None = None  # user named by the current JSON record

    def scan(self, raw: str) -> None:
        record = parse_record(raw)
        line = record.text if record else raw
        self.user = record.user if record else None
        timestamp, when = self.clock.parse(line)
        when = when or self.clock.last or datetime.min
        ip = (record.ip if record else None) or extract_ip(line)
        if record and record.windows:
            self._scan_windows((raw, timestamp, when), ip, record.windows)
            return
        # Attackers URL-encode payloads, sometimes twice.
        decoded = unquote_plus(unquote_plus(line)) if "%" in line or "+" in line else line
        http = match_request(line)
        at = (raw, timestamp, when)

        if not http and not record and _ACCESS_LOG_RE.match(line):
            # A malformed web request. Everything after the client address is attacker-written,
            # so it must not be read as a login or a host command.
            quoted = _QUOTED_RE.search(line)
            request = unquote_plus(unquote_plus(quoted[1])) if quoted else ""
            for rule in _INJECTION_RULES + _URL_RULES:
                if rule.matches(request):
                    self._report(rule, at, ip, None)
                    return
            return

        if self._scan_login(at, line, ip, http, bool(record and record.ip)):
            return

        status = int(http["status"]) if http else None
        if http:
            target = unquote_plus(unquote_plus(http["target"]))
            checks = ((_INJECTION_RULES, decoded), (_URL_RULES, target))
        else:
            checks = ((_INJECTION_RULES, decoded), (_HOST_RULES, line))

        for rules, text in checks:
            for rule in rules:
                if rule.matches(text):
                    self._report(rule, at, ip, status)
                    return

        if http and status is not None and status < 400 and ip in self.compromised:
            self._report(_POST_COMPROMISE, at, ip, status)

    def _scan_windows(self, at: tuple, ip: str, event: WindowsEvent) -> None:
        user = event.get("TargetUserName")
        if event.provider.lower() == "microsoft-windows-security-auditing":
            # 4771 with status 0x18 is a wrong password checked by a domain controller.
            if event.id == 4625 or (event.id == 4771 and event.get("Status") == "0x18"):
                self._login_failure(at, ip, str(event.id), user, "windows")
                return
            if event.id == 4624:
                self._windows_logon(at, ip, user, event)
                return

        for finding in find(event):
            severity, explanation = finding.severity, finding.explanation
            if finding.actor and finding.actor.lower() in self.compromised_users:
                severity = "Critical"
                explanation += " This account had already been taken over after repeated failures."
            key = ("windows", finding.title, explanation)
            self._group(key, at, finding.title, severity, explanation, ip).add(*at)

    def _windows_logon(self, at: tuple, ip: str, user: str, event: WindowsEvent) -> None:
        kind = INTERACTIVE_LOGONS.get(event.get("LogonType"))
        if kind is None or is_machine_account(user):
            return
        if self._login_success(at, ip, "windows", f"{kind} login as {user}", user):
            self.compromised_users.add(user.lower())
        elif kind == "Remote Desktop" and is_public(ip):
            self._group(
                ("rdp", ip, user), at, "Remote Desktop login from the internet", "Warning",
                f"{user} logged in to {event.computer} from a public address. "
                "Confirm this was expected.", ip,
            ).add(*at)

    def _scan_login(
        self, at: tuple, line: str, ip: str, http: re.Match | None, ip_known: bool = False
    ) -> bool:
        raw, timestamp, when = at
        if http:
            path = http["target"].split("?")[0].lower()
            if http["method"] != "POST" or not _LOGIN_PATH_RE.search(path):
                return False
            status = int(http["status"])
            if status in (401, 403):
                self._login_failure(at, ip, "http", self.user, path)
                return True
            if status < 400:
                return self._login_success(at, ip, path, "The web login", self.user)
            return False

        accepted = ACCEPTED_RE.search(line)
        failures = [(m.start(), kind) for kind, p in FAILURE_KINDS if (m := p.search(line))]
        if (accepted or failures) and not ip_known:
            ip = login_source(line) or ip
        # The user name can contain either phrase; the message type is the one that comes first.
        if accepted and not (failures and min(failures)[0] < accepted.start()):
            user, method = accepted["user"], accepted["method"].lower()
            if self._login_success(at, ip, "host", f"{method} login as {user}", user):
                return True
            if user == "root" and method != "publickey":
                group = self._group(
                    ("root", ip), at, "Direct root login", "Warning",
                    "Root logged in remotely with a password. Confirm this was expected.", ip,
                )
                group.add(raw, timestamp, when)
            return True

        if failures:
            user = USER_RE.search(line)
            name = self.user or (user["user"] if user else None)
            # Keep the order of FAILURE_KINDS, not of the line.
            self._login_failure(at, ip, failures[0][1], name, "host")
            return True

        if _LOGIN_OK_RE.search(line):
            return self._login_success(at, ip, "host", "The login", self.user)
        return False

    def _login_failure(self, at: tuple, ip: str, kind: str, user: str | None, where: str) -> None:
        line, timestamp, when = at
        group = self._group(("login", ip, where), at, "", "Info", "", ip, cls=LoginFailures)
        group.add(line, timestamp, when)
        group.kinds[kind] = group.kinds.get(kind, 0) + 1
        if user and user not in group.users:
            group.users.append(user)

    def _login_success(self, at: tuple, ip: str, where: str, what: str, user: str | None) -> bool:
        """Report a compromise if this login follows a run of failures."""
        line, timestamp, when = at
        failures = self.open.pop(("login", ip, where), None)
        if (
            ip == "N/A"
            or failures is None
            or failures.attempts < COMPROMISE_THRESHOLD
            or abs(when - failures.last) > BURST_GAP
        ):
            return False
        self.compromised[ip] = f"{ip} logged in" + (f" as {user}" if user else "")
        self.compromised[ip] += f" after {failures.attempts} failed attempts"
        group = self._group(
            ("compromise", ip, where, len(self.groups)), at,
            "Successful login after repeated failures", "Critical",
            f"{what[0].upper()}{what[1:]} succeeded after {failures.attempts} failures from the same source. "
            "The account may be compromised.", ip,
        )
        group.add(line, timestamp, when)
        return True

    def _report(self, rule: Rule, at: tuple, ip: str, status: int | None) -> None:
        line, timestamp, when = at
        severity, explanation = rule.severity, rule.explanation
        outcome = None
        if status is not None:
            outcome = "rejected" if 400 <= status < 500 else "answered"
            if outcome == "rejected":
                severity = "Warning" if severity == "Critical" else severity
                explanation += " The server rejected it (4xx)."
            else:
                explanation += f" The server answered {status}, so check whether it succeeded."
        if ip in self.compromised:
            severity = "Critical" if outcome != "rejected" else severity
            explanation += " This source had already logged in after repeated failures."
        # Host commands are kept as separate steps; repeated web requests are grouped.
        key: tuple = ("rule", rule.title, ip, severity, explanation)
        if status is None:
            key += (len(self.groups),)
        self._group(key, at, rule.title, severity, explanation.strip(), ip).add(line, timestamp, when)

    def _group(
        self, key: tuple, at: tuple, title: str, severity: str, explanation: str, ip: str,
        cls: type[Group] = Group,
    ) -> Group:
        _, timestamp, when = at
        group = self.open.get(key)
        if group is None or abs(when - group.last) > BURST_GAP:
            group = cls(title, severity, explanation, ip, timestamp, when, when, timestamp)
            self.open[key] = group
            self.groups.append(group)
        return group

    def events(self) -> list[dict]:
        for group in self.groups:
            if isinstance(group, LoginFailures):
                group.finish()
        return [g.to_event() for g in sorted(self.groups, key=lambda g: g.first)]


def heuristic_analyze(cleaned: str, lines_analyzed: int) -> dict:
    """Rule-based DFIR timeline used when no LLM is available."""
    scanner = Scanner()
    for line in cleaned.splitlines():
        scanner.scan(line)
    events = scanner.events()

    critical = sum(e["severity"] == "Critical" for e in events)
    warning = sum(e["severity"] == "Warning" for e in events)

    if scanner.compromised or critical >= 3:
        risk = "Critical"
    elif critical:
        risk = "High"
    elif warning:
        risk = "Medium"
    else:
        risk = "Low"

    if events:
        titles = list(dict.fromkeys(
            e["event_title"] for e in sorted(events, key=lambda e: -SEVERITY_RANK[e["severity"]])
        ))
        summary = (
            f"Scanned {lines_analyzed} log lines and found {len(events)} events "
            f"({critical} critical, {warning} warning). "
        )
        if scanner.compromised:
            summary += f"Possible compromise: {'; '.join(list(scanner.compromised.values())[:5])}. "
        summary += f"Main findings: {', '.join(titles[:5])}."
    else:
        summary = (
            f"Scanned {lines_analyzed} log lines and found no known attack patterns. "
            "This does not rule out activity the rules don't cover."
        )

    return {
        "summary": summary,
        "overall_risk": risk,
        "timeline": events,
        "lines_analyzed": lines_analyzed,
        "suspicious_events": len(events),
        "provider_used": "heuristic",
    }
