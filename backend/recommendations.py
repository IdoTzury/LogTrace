"""Suggested next steps, chosen from the kinds of events in a timeline."""

from __future__ import annotations

import re

_CONTAIN = (
    "Treat the affected account as compromised: disable it or reset its password, end its active "
    "sessions, and revoke its keys and tokens."
)

# Matched against event titles by keyword, so they also work for titles written by an LLM.
# Ordered by urgency: contain first, then investigate, then prevent.
_STEPS: tuple[tuple[str, str], ...] = (
    (r"after repeated failures|compromise|account takeover", _CONTAIN),
    (
        r"compromise|after repeated failures|credential|remote download|download command|command execution"
        r"|suspicious (service|scheduled|command)|malware|backup deletion|encoded powershell",
        "Isolate the affected machine from the network, but keep it powered on so memory and disk "
        "evidence can be collected.",
    ),
    (
        r"log cleared|security software disabled|audit policy",
        "Collect logs from other places, such as a central log server, firewall or domain controller: "
        "local logs may be incomplete.",
    ),
    (
        r"credential (dumping|file)|/etc/shadow",
        "Reset the passwords of every account used on the affected machine, starting with administrators.",
    ),
    (
        r"account created|privileged group",
        "Confirm each new account and group change with its owner, and remove any that were not approved.",
    ),
    (
        r"service installed|scheduled task",
        "Check what the new services or scheduled tasks run. Save a copy of the program before removing it.",
    ),
    (
        r"download|command execution|malware|encoded powershell",
        "Save the downloaded files and commands, and search other machines for the same names, hashes and addresses.",
    ),
    (
        r"backup deletion",
        "Check that offline or off-site backups are intact, and look for signs of ransomware on other machines.",
    ),
    (
        r"sql injection",
        "Check whether the targeted pages use parameterized queries, and review database logs for unusual reads.",
    ),
    (r"xss|cross-site", "Check that the targeted pages escape user input, and set a Content Security Policy."),
    (
        r"traversal|sensitive file",
        "Check which requested files the server returned. If any held secrets, replace those secrets.",
    ),
    (
        r"brute.?force|failed login|after repeated failures|locked out",
        "Turn on multi-factor authentication, limit login attempts, and block the source addresses.",
    ),
    (
        r"root login|remote desktop|admin endpoint",
        "Restrict remote and administrator access to a VPN or known addresses. For SSH, turn off root "
        "and password logins.",
    ),
)
_COMPILED = tuple((re.compile(pattern, re.I), step) for pattern, step in _STEPS)


def recommend(timeline: list[dict]) -> list[str]:
    titles = [e["event_title"] for e in timeline if e["severity"] != "Info"]
    return [step for pattern, step in _COMPILED if any(pattern.search(t) for t in titles)]
