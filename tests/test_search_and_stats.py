"""Whole-log search and statistics tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend import search as search_module
from backend.main import app
from backend.search import PAGE_SIZE, remember, search
from backend.stats import summarize

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("AI_PROVIDER", "heuristic")
    monkeypatch.setattr("backend.security.RateLimitMiddleware._allowed", lambda *_: True)
    return TestClient(app, base_url="http://localhost")


def top(name: str, sample: str) -> dict[str, int]:
    fields = summarize((SAMPLES / sample).read_text())["fields"]
    return {c["value"]: c["count"] for f in fields if f["name"] == name for c in f["top"]}


def lines(query: str, text: str) -> list[int]:
    return [m["line"] for m in search(remember(text), query)["matches"]]


def test_web_stats():
    addresses = top("Source addresses", "sample_apache.log")
    assert list(addresses.items())[0] == ("192.168.1.55", 10)
    assert top("URLs", "sample_apache.log")["/api/login"] == 8
    assert top("Status codes", "sample_apache.log")["401"] == 7
    assert top("User agents", "sample_ctf.log")["curl/8.5"] == 1


def test_ssh_stats_and_time_range():
    assert top("Users", "sample_ssh.log") == {"root": 9, "deploy": 2, "admin": 1, "ubuntu": 1}
    stats = summarize((SAMPLES / "sample_ssh.log").read_text())
    assert (stats["first_time"], stats["last_time"]) == ("Nov 15 07:00:01", "Nov 15 09:22:11")


def test_windows_and_json_stats():
    assert top("Windows event IDs", "sample_windows.jsonl")["4625"] == 6
    assert "Administrators" not in top("Users", "sample_windows.jsonl")  # a group, not a user
    assert top("Users", "sample_app.jsonl")["alice"] == 4
    agent = summarize('{"method":"GET","path":"/","status":200,"user_agent":"sqlmap/1.8"}')
    assert {"name": "User agents", "unique": 1, "top": [{"value": "sqlmap/1.8", "count": 1}]} in agent["fields"]


def test_stats_use_the_real_login_address():
    stats = summarize("Nov 15 07:00:01 h sshd[1]: Failed password for invalid user 8.8.8.8 from 1.2.3.4 port 5")
    assert stats["fields"][0]["top"] == [{"value": "1.2.3.4", "count": 1}]


def test_empty_stats():
    assert summarize("nothing to count")["fields"] == []


def test_query_syntax():
    text = "GET /login 200\nPOST /login 401\n\nPOST /LOGIN 200\nlogin POST"
    assert lines("post login", text) == [2, 4, 5]
    assert lines('"post /login"', text) == [2, 4]
    assert lines("login -post", text) == [1]
    assert lines(".*", text) == []  # plain text, not a pattern


def test_paging():
    log_id = remember("hit\n" * (PAGE_SIZE + 5))
    first, second = search(log_id, "hit"), search(log_id, "hit", PAGE_SIZE)
    assert (first["total"], len(first["matches"]), len(second["matches"])) == (PAGE_SIZE + 5, PAGE_SIZE, 5)
    assert second["matches"][0]["line"] == PAGE_SIZE + 1


def test_old_logs_are_forgotten():
    first = remember("a")
    for _ in range(search_module.MAX_LOGS):
        remember("b")
    assert search(first, "a") is None


def test_search_api_covers_lines_without_events(client):
    data = (SAMPLES / "sample_apache.log").read_bytes()
    result = client.post("/api/analyze/file", files={"file": ("a.log", data)}).json()
    res = client.post("/api/search", json={"log_id": result["log_id"], "query": "robots.txt"})
    assert [m["line"] for m in res.json()["matches"]] == [13]
    assert client.post("/api/search", json={"log_id": "guess", "query": "x"}).status_code == 404
    evil = client.post(
        "/api/search", json={"log_id": result["log_id"], "query": "x"}, headers={"Origin": "https://evil.example"}
    )
    assert evil.status_code == 403
