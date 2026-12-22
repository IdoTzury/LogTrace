"""Windows event logs: reads .evtx files and describes security-relevant events."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from io import BytesIO
from typing import Any

from evtx import PyEvtxParser

EVTX_MAGIC = b"ElfFile\x00"
MAX_EVENTS = 200_000
MAX_JSON_CHARS = 96 * 1024 * 1024

_EMPTY = (None, "", "-", "{00000000-0000-0000-0000-000000000000}")


# --- Reading ----------------------------------------------------------------


def evtx_to_json_lines(data: bytes) -> tuple[str, int]:
    """Convert an .evtx file to one JSON event per line.

    Returns the text and the number of sections that could not be read.
    Raises ValueError if the file is not an event log or is too large.
    """
    if not data.startswith(EVTX_MAGIC):
        raise ValueError("File is not a valid .evtx event log.")
    try:
        records = iter(PyEvtxParser(BytesIO(data)).records_json())
    except (OSError, RuntimeError):
        raise ValueError("File is not a valid .evtx event log.") from None

    lines: list[str] = []
    damaged = size = 0
    while True:
        try:
            record = next(records)
        except StopIteration:
            break
        except RuntimeError as exc:
            # Live logs end in unused, zero-filled chunks. Those are normal, not damage.
            if not re.search(r"found `\[(\s*0,?)+\s*\]`", str(exc)):
                damaged += 1
            continue
        event = json.loads(record["data"]).get("Event")
        line = json.dumps(_compact(event), ensure_ascii=False) if isinstance(event, dict) else ""
        lines.append(line)
        size += len(line)
        if len(lines) > MAX_EVENTS or size > MAX_JSON_CHARS:
            raise ValueError(f"Event log is too large (limit: {MAX_EVENTS:,} events).")
    return "\n".join(line for line in lines if line), damaged


def _dig(data: Any, *path: str) -> Any:
    for key in path:
        data = data.get(key) if isinstance(data, dict) else None
    return data


def _compact(event: dict) -> dict:
    """Keep the fields an analyst needs, so evidence stays readable."""
    system = event.get("System")
    event_id = _dig(system, "EventID")
    if isinstance(event_id, dict):
        event_id = event_id.get("#text")
    details = event.get("EventData")
    if not isinstance(details, dict):
        # UserData wraps the fields in one provider-specific element.
        user_data = event.get("UserData")
        inner = [v for v in user_data.values() if isinstance(v, dict)] if isinstance(user_data, dict) else []
        details = next((v for v in inner if set(v) != {"xmlns"}), {})
    return {
        "TimeCreated": _dig(system, "TimeCreated", "#attributes", "SystemTime"),
        "EventID": event_id,
        "RecordID": _dig(system, "EventRecordID"),
        "Computer": _dig(system, "Computer"),
        "Provider": _dig(system, "Provider", "#attributes", "Name"),
        "EventData": {
            k: v for k, v in details.items() if k != "#attributes" and v not in _EMPTY
        },
    }


@dataclass(frozen=True)
class WindowsEvent:
    id: int
    time: str
    provider: str
    computer: str
    data: dict[str, str]

    def get(self, key: str) -> str:
        return self.data.get(key, "")

    @property
    def ip(self) -> str:
        raw = self.get("IpAddress")
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            return "N/A"
        return str(getattr(address, "ipv4_mapped", None) or address)


def from_json(data: dict) -> WindowsEvent | None:
    """Recognize a Windows event in our own, evtx_dump's or Winlogbeat's JSON layout."""
    winlog = data.get("winlog")
    if isinstance(data.get("Event"), dict):
        data = _compact(data["Event"])
    elif isinstance(winlog, dict):
        data = {
            "TimeCreated": data.get("@timestamp"),
            "EventID": winlog.get("event_id"),
            "Computer": winlog.get("computer_name"),
            "Provider": winlog.get("provider_name"),
            "EventData": winlog.get("event_data") or winlog.get("user_data"),
        }
    if "EventID" not in data or not str(data.get("Provider") or ""):
        return None
    if not re.fullmatch(r"\d{1,5}", str(data["EventID"])):
        return None
    details = data.get("EventData")
    return WindowsEvent(
        id=int(data["EventID"]),
        time=str(data.get("TimeCreated") or ""),
        provider=str(data["Provider"]),
        computer=str(data.get("Computer") or "unknown host"),
        data={
            str(k): v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
            for k, v in (details.items() if isinstance(details, dict) else ())
            if v not in _EMPTY
        },
    )


# --- Rules ------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    title: str
    severity: str
    explanation: str
    actor: str = ""


@dataclass(frozen=True)
class CommandRule:
    title: str
    explanation: str
    patterns: tuple[re.Pattern[str], ...] = field(default=())

    def matches(self, text: str) -> bool:
        return all(p.search(text) for p in self.patterns)


def _rule(title: str, explanation: str, *patterns: str) -> CommandRule:
    # Separate patterns, all required, stay fast where "a.*b" would be slow on long input.
    return CommandRule(title, explanation, tuple(re.compile(p, re.I) for p in patterns))


COMMAND_RULES = (
    _rule(
        "Credential dumping", "The command matches a known credential theft technique.",
        r"(mimikatz|sekurlsa::|lsadump::|comsvcs(\.dll)?\W+(minidump|#\+?24))",
    ),
    _rule(
        "Credential dumping", "The command dumps the memory of the process that holds credentials.",
        r"\bprocdump", r"\blsass",
    ),
    _rule(
        "Backup deletion", "The command removes backups or recovery options, as ransomware does.",
        r"\b(vssadmin|wmic|wbadmin|bcdedit)\b",
        r"(delete\s+shadows|shadowcopy\s+delete|delete\s+(catalog|systemstatebackup)|recoveryenabled\s+no)",
    ),
    _rule(
        "Event log cleared by command", "The command erases event logs.",
        r"(\bwevtutil(\.exe)?\W+(cl|clear-log)\b|\bclear-eventlog\b)",
    ),
    _rule(
        "Security software disabled", "The command turns off Microsoft Defender protection.",
        r"\bset-mppreference\b", r"-disable\w+\W+(\$?true|1)\b",
    ),
    _rule(
        "Encoded PowerShell command", "PowerShell was given an encoded command, which hides what it does.",
        r"\b(powershell|pwsh)\b", r"\s[-/]e(c|nc\w*)?\s+[\"']?[A-Za-z0-9+/=]{20}",
    ),
    _rule(
        "Suspicious download command", "The command downloads content with a technique attackers favour.",
        r"(\.downloadstring\(|\bcertutil\b|\bbitsadmin\b|\bmshta\b)", r"https?://",
    ),
)

_SUSPICIOUS_PROGRAM_RE = re.compile(
    r"(\\temp\\|\\users\\|\\perflogs\\|\\admin\$|%comspec%|\bcmd(\.exe)?\W+/c\b"
    r"|\b(powershell|pwsh|mshta|rundll32|regsvr32|psexesvc)\b)",
    re.I,
)

# Well-known identifiers of groups that give control of a machine or domain.
_ADMIN_GROUP_RE = re.compile(r"^S-1-5-(32-(544|551|555)|21-.+-(512|518|519))$")

INTERACTIVE_LOGONS = {
    "2": "local", "3": "network", "7": "unlock", "8": "network", "10": "Remote Desktop",
    "11": "cached",
}


def is_machine_account(name: str) -> bool:
    return not name or name.endswith("$") or name.upper() in {
        "SYSTEM", "ANONYMOUS LOGON", "LOCAL SERVICE", "NETWORK SERVICE",
    }


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def find(event: WindowsEvent) -> list[Finding]:
    """Findings that can be judged from one event alone (logins are correlated elsewhere)."""
    provider = event.provider.lower()
    actor = event.get("SubjectUserName")
    host = event.computer
    by = f" by {actor}" if actor else ""

    if provider == "microsoft-windows-eventlog" and event.id in (104, 1102):
        log = event.get("Channel") or ("Security" if event.id == 1102 else "event")
        return [Finding(
            "Event log cleared", "Critical",
            f"The {log} log on {host} was cleared{by}. Attackers do this to hide earlier activity.",
            actor,
        )]

    if provider == "microsoft-windows-security-auditing":
        return _security_findings(event, actor, by, host)

    if provider == "service control manager" and event.id == 7045:
        return _service(event, event.get("ImagePath"), "", host)
    if provider == "microsoft-windows-sysmon" and event.id == 1:
        user = event.get("User").rsplit("\\", 1)[-1]
        return _commands(event.get("CommandLine"), user, host)
    if provider == "microsoft-windows-powershell" and event.id == 4104:
        return _commands("powershell " + event.get("ScriptBlockText"), "", host)
    if provider == "microsoft-windows-windows defender":
        if event.id in (1116, 1117):
            threat = event.get("Threat Name") or "a threat"
            return [Finding("Malware detected", "Critical", f"Microsoft Defender found {threat} on {host}.")]
        if event.id == 5001:
            return [Finding(
                "Security software disabled", "Critical",
                f"Microsoft Defender real-time protection was turned off on {host}.",
            )]
    return []


def _security_findings(event: WindowsEvent, actor: str, by: str, host: str) -> list[Finding]:
    target = event.get("TargetUserName") or "unknown"
    if event.id == 4688:
        return _commands(event.get("CommandLine"), actor, host)
    if event.id == 4697:
        return _service(event, event.get("ServiceFileName"), actor, host)
    if event.id == 4698:
        suspicious = _SUSPICIOUS_PROGRAM_RE.search(event.get("TaskContent"))
        return [Finding(
            "Suspicious scheduled task" if suspicious else "Scheduled task created",
            "Critical" if suspicious else "Warning",
            f"Task {event.get('TaskName') or 'unknown'} was created on {host}{by}.", actor,
        )]
    if event.id == 4720:
        return [Finding(
            "User account created", "Warning", f"Account {target} was created on {host}{by}.", actor,
        )]
    if event.id in (4728, 4732, 4756) and _ADMIN_GROUP_RE.match(event.get("TargetSid")):
        member = event.get("MemberName") or event.get("MemberSid") or "unknown"
        return [Finding(
            "User added to privileged group", "Warning",
            f"{member} was added to {target} on {host}{by}.", actor,
        )]
    if event.id == 4740:
        return [Finding("Account locked out", "Warning", f"Account {target} was locked out.")]
    if event.id == 4719 and not is_machine_account(actor):
        return [Finding(
            "Audit policy changed", "Warning",
            f"Security logging settings were changed on {host}{by}.", actor,
        )]
    return []


def _service(event: WindowsEvent, program: str, actor: str, host: str) -> list[Finding]:
    name = event.get("ServiceName") or "unknown"
    if _SUSPICIOUS_PROGRAM_RE.search(program):
        return [Finding(
            "Suspicious service installed", "Critical",
            f"Service {name} on {host} runs a script or a program from an unusual location.", actor,
        )]
    return [Finding("Service installed", "Info", f"A service was installed on {host}.", actor)]


def _commands(command: str, actor: str, host: str) -> list[Finding]:
    by = f" by {actor}" if actor else ""
    return [
        Finding(rule.title, "Critical", f"{rule.explanation} It ran on {host}{by}.", actor)
        for rule in COMMAND_RULES if command and rule.matches(command)
    ]
