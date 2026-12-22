"""CTF flag finder tests."""

from __future__ import annotations

import base64
import codecs
import time
from pathlib import Path
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from backend.flags import MAX_FLAGS, find_flags
from backend.main import app

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "sample_ctf.log"
FLAG = "flag{h1dden_in_logs}"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def values(text: str, prefix: str = "") -> list[str]:
    return [f["value"] for f in find_flags(text, prefix)]


@pytest.mark.parametrize(
    ("hidden", "encoding"),
    [
        (FLAG, "plain text"),
        ("".join(f"%{b:02x}" for b in FLAG.encode()), "URL"),
        (b64(FLAG.encode()), "Base64"),
        (b64(FLAG.encode()).rstrip("="), "Base64"),
        (base64.urlsafe_b64encode(b"??>>" + FLAG.encode()).decode(), "Base64"),
        (b64(FLAG.encode("utf-16-le")), "Base64"),
        (base64.b32encode(FLAG.encode()).decode(), "Base32"),
        (FLAG.encode().hex(), "hex"),
        (FLAG.encode().hex(" "), "hex"),
        ("".join(f"\\x{b:02x}" for b in FLAG.encode()), "hex"),
        (codecs.encode(FLAG, "rot13"), "ROT13"),
        (b64(FLAG.encode().hex().encode()), "Base64 → hex"),
        (quote(b64(b64(FLAG.encode()).encode())), "URL → Base64 → Base64"),
    ],
)
def test_encodings(hidden, encoding):
    [flag] = find_flags(f"first line\n\nGET /a?x={hidden} HTTP/1.1")
    assert (flag["value"], flag["encoding"], flag["line"]) == (FLAG, encoding, 3)


def test_base64_joined_to_a_path():
    for path in ("/a/", "/ab/", "/abc/", "/abcd/"):
        assert values(f"GET {path}{b64(FLAG.encode())}") == [FLAG]


def test_event_names_and_custom_prefix():
    assert values("x picoCTF{a_b} HTB{c d} THM{e}") == ["picoCTF{a_b}", "HTB{c d}", "THM{e}"]
    assert values("SCE{mine}") == []
    assert values("SCE{mine}", "SCE") == ["SCE{mine}"]
    assert values(b64(b"SCE{mine_too}"), "sce") == ["SCE{mine_too}"]


def test_ordinary_logs_have_no_flags():
    for name in ("sample_apache.log", "sample_ssh.log", "sample_app.jsonl", "sample_windows.jsonl"):
        assert find_flags((SAMPLE.parent / name).read_text()) == []


def test_repeats_are_reported_once_and_results_are_capped():
    assert len(find_flags(f"{FLAG}\n" * 5)) == 1
    assert len(find_flags("\n".join(f"flag{{{i}}}" for i in range(500)))) == MAX_FLAGS


@pytest.mark.parametrize("unit", ["QUFB", "flag{", "41", "%41", "\\x41", "_", "A" * 16 + " "])
def test_crafted_lines_are_searched_quickly(unit):
    started = time.perf_counter()
    find_flags((unit * 500_000)[:500_000])
    assert time.perf_counter() - started < 5


def test_api(monkeypatch):
    monkeypatch.setenv("AI_PROVIDER", "heuristic")
    monkeypatch.setattr("backend.security.RateLimitMiddleware._allowed", lambda *_: True)
    client = TestClient(app, base_url="http://localhost")
    res = client.post("/api/analyze/file", files={"file": ("ctf.log", SAMPLE.read_bytes())})
    assert [(f["value"], f["encoding"]) for f in res.json()["flags"]] == [
        ("flag{user_agents_talk}", "plain text"),
        ("flag{url_encoded}", "URL"),
        ("flag{base64_in_a_query}", "Base64"),
        ("flag{two_layers_deep}", "Base64 → hex"),
        ("flag{rotated_thirteen}", "ROT13"),
        ("flag{p0wershell_is_utf16}", "Base64"),
    ]
    files = {"file": ("a.log", b"SCE{x}")}
    res = client.post("/api/analyze/file", files=files, data={"flag_prefix": "SCE"})
    assert res.json()["flags"][0]["value"] == "SCE{x}"
    bad = client.post("/api/analyze/text", json={"text": "x", "flag_prefix": "(a+)+$"})
    assert bad.status_code == 422
