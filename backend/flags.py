"""Undoes common encodings: finds hidden CTF flags and makes evidence readable."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
from urllib.parse import unquote_plus

MAX_FLAGS = 50
MAX_DEPTH = 3  # layers of encoding to undo, e.g. Base64 inside hex inside a URL
MAX_EXCERPT_CHARS = 300
KNOWN_NAMES = ("flag", "ctf", "htb", "thm")

_BASE64_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}")
_BASE32_RE = re.compile(r"[A-Z2-7]{16,}")
_HEX_RE = re.compile(r"[0-9A-Fa-f]{12,}|(?:(?:\\x|0x)[0-9A-Fa-f]{2},? ?){6,}|[0-9A-Fa-f]{2}(?:[ :][0-9A-Fa-f]{2}){5,}")
_PRINTABLE = bytes((9, 10, 13, *range(32, 127)))
_HEX_NOISE_RE = re.compile(r"\\x|0x|[^0-9A-Fa-f]")


class _Matcher:
    """Finds NAME{...}. A plain substring check first skips almost every line cheaply."""

    def __init__(self, names: tuple[str, ...]) -> None:
        self.names = tuple(name.lower() for name in names)
        # Allows event names around the keyword, such as picoCTF{...} or MyFlag_2026{...}.
        words = "|".join(re.escape(name) for name in names)
        self.pattern = re.compile(
            rf"[A-Za-z0-9_]{{0,16}}(?:{words})[A-Za-z0-9_]{{0,8}}\{{[ -z|~]{{1,200}}\}}", re.I
        )

    def find(self, text: str) -> list[str]:
        if "{" not in text:
            return []
        lowered = text.lower()
        if not any(name in lowered for name in self.names):
            return []
        return [match[0] for match in self.pattern.finditer(text)]


def find_flags(text: str, prefix: str = "") -> list[dict]:
    """Search every line. The prefix is the event's own flag name, such as "SCE" for SCE{...}."""
    names = KNOWN_NAMES + ((prefix,) if prefix else ())
    plain = _Matcher(names)
    rot13 = _Matcher(tuple(codecs.encode(name, "rot13") for name in names))
    found: dict[str, dict] = {}
    # Logs repeat the same names and IDs on most lines, so each is only decoded once.
    seen: set[str] = set()
    for number, line in enumerate(text.splitlines(), 1):
        for value, steps in _search(line, plain, rot13, seen, 0):
            if value not in found:
                found[value] = {
                    "value": value,
                    "line": number,
                    "encoding": " → ".join(steps) or "plain text",
                    "excerpt": line.strip()[:MAX_EXCERPT_CHARS],
                }
                if len(found) >= MAX_FLAGS:
                    return list(found.values())
    return list(found.values())


def _search(text: str, plain: _Matcher, rot13: _Matcher, seen: set[str], depth: int):
    """Yield (flag, encodings undone, outermost first)."""
    for value in plain.find(text):
        yield value, []
    for value in rot13.find(text):
        yield codecs.encode(value, "rot13"), ["ROT13"]
    if depth >= MAX_DEPTH:
        return
    for name, decoded in _decodings(text, seen):
        for value, steps in _search(decoded, plain, rot13, seen, depth + 1):
            yield value, [name, *steps]


def _tokens(pattern: re.Pattern, text: str, seen: set[str]):
    for match in pattern.finditer(text):
        token = match[0]
        key = f"{pattern.pattern[:12]}{token}"
        if key not in seen:
            seen.add(key)
            yield token


def _decodings(text: str, seen: set[str]):
    if "%" in text:
        decoded = unquote_plus(text)
        if decoded != text:
            yield "URL", decoded
    for token in _tokens(_HEX_RE, text, seen):
        digits = _HEX_NOISE_RE.sub("", token)
        # Text glued to the front can shift the pairs by one digit.
        for start in (0, 1):
            readable = _readable(bytes.fromhex(digits[start: start + (len(digits) - start) // 2 * 2]))
            if readable:
                yield "hex", readable
                break
    for token in _tokens(_BASE64_RE, text, seen):
        token = token.replace("-", "+").replace("_", "/")
        for start in range(4):
            usable = token[start:]
            usable = usable[: len(usable) - (len(usable) % 4 == 1)]
            readable = _readable(binascii.a2b_base64(usable + "=" * (-len(usable) % 4)))
            if readable:
                yield "Base64", readable
                break
    for token in _tokens(_BASE32_RE, text, seen):
        token = token[: len(token) - {1: 1, 3: 1, 6: 1}.get(len(token) % 8, 0)]
        readable = _readable(base64.b32decode(token + "=" * (-len(token) % 8)))
        if readable:
            yield "Base32", readable


def _readable(data: bytes) -> str:
    """Decode to text, or return an empty string if it looks like random bytes."""
    if len(data) >= 8 and data[1::2].count(0) > len(data) * 0.4:
        data = data[: len(data) // 2 * 2].decode("utf-16-le", "replace").encode("ascii", "replace")
    unprintable = len(data.translate(None, _PRINTABLE))
    return data.decode("latin-1") if data and unprintable <= len(data) * 0.15 else ""


# --- Readable evidence ------------------------------------------------------

_CHUNK_RE = re.compile(r"[^\s\"']+")
# Windows writes message codes as %%2313, which are not URL encoding.
_PERCENT_RE = re.compile(r"(?<!%)%[0-9A-Fa-f]{2}")
_MIN_DECODED_CHARS = 6


def reveal(line: str, max_items: int, max_chars: int) -> list[dict[str, str]]:
    """Decoded versions of the encoded parts of a line, for showing next to it."""
    found: dict[str, str] = {}
    for text, steps in _reveal(line, 0):
        found.setdefault(text.strip()[:max_chars], " → ".join(steps))
        if len(found) >= max_items:
            break
    return [{"encoding": encoding, "text": text} for text, encoding in found.items()]


def _reveal(text: str, depth: int):
    """Yield (decoded text, encodings undone), following nested encodings to the end."""
    if depth >= MAX_DEPTH:
        return
    decodings = [
        ("URL", unquote_plus(chunk)) for chunk in _CHUNK_RE.findall(text) if _PERCENT_RE.search(chunk)
    ]
    # URL-encoded parts are followed above, so the rest is only searched for other encodings.
    decodings += [(name, value) for name, value in _decodings(text, set()) if name != "URL"]
    for name, decoded in decodings:
        deeper = list(_reveal(decoded, depth + 1))
        for value, steps in deeper:
            yield value, [name, *steps]
        if (name == "URL" or not deeper) and _is_meaningful(decoded, name):
            yield decoded, [name]


def _is_meaningful(text: str, name: str) -> bool:
    """Reject random-looking results: ordinary words and IDs can be valid Base64 or hex."""
    if len(text) < _MIN_DECODED_CHARS or not all(c.isprintable() or c in "\r\n\t" for c in text):
        return False
    if name == "URL":
        return True
    return text.isascii() and sum(c.isalpha() for c in text) >= len(text) * 0.4
