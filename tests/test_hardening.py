"""Regression tests for problems found in the security review."""

from __future__ import annotations

import asyncio
import time

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from backend import security, work
from backend.detection import heuristic_analyze
from backend.main import app


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("AI_PROVIDER", "heuristic")
    monkeypatch.setattr("backend.security.RateLimitMiddleware._allowed", lambda *_: True)
    return TestClient(app, base_url="http://localhost")


def scan(*lines: str) -> list[tuple[str, str]]:
    result = heuristic_analyze("\n".join(lines), len(lines))
    return [(e["event_title"], e["source_ip"]) for e in result["timeline"]]


def ssh(second: int, message: str) -> str:
    return f"Nov 15 07:00:{second:02} host sshd[1]: {message}"


@pytest.mark.parametrize("user", ["8.8.8.8", "a from 8.8.8.8 port 1 ssh2", "from 8.8.8.8"])
def test_user_name_cannot_forge_the_source_address(user):
    line = ssh(1, f"Failed password for invalid user {user} from 1.2.3.4 port 5 ssh2")
    assert scan(line) == [("Failed login", "1.2.3.4")]


def test_user_name_cannot_forge_a_takeover():
    lines = [ssh(i, "Failed password for invalid user x from 9.9.9.9 port 5 ssh2") for i in range(4)]
    lines.append(ssh(5, "Failed password for invalid user Accepted password for root from 9.9.9.9 from 1.2.3.4 port 5"))
    assert scan(*lines) == [("Repeated failed logins", "9.9.9.9"), ("Failed login", "1.2.3.4")]


def test_malformed_web_request_cannot_pose_as_a_login():
    prefix = "1.2.3.4 - - [15/Nov/2026:07:00:0{} +0000] "
    lines = [prefix.format(i) + r'"\x16\x03" 400 0 "-" "Failed password for root"' for i in range(6)]
    lines.append(prefix.format(7) + '"-" 400 0 "-" "Accepted password for root from 1.2.3.4"')
    assert scan(*lines) == []


def test_attack_in_malformed_web_request_is_still_found():
    line = '1.2.3.4 - - [15/Nov/2026:07:00:01 +0000] "get /../../etc/passwd HTTP/1.1" 200 5'
    assert scan(line) == [("Path traversal attempt", "1.2.3.4")]


def test_escaped_quotes_do_not_freeze_the_scanner():
    started = time.perf_counter()
    scan('"GET \\' * 100_000)
    assert time.perf_counter() - started < 5


def test_declared_and_chunked_oversized_bodies_are_refused(client, monkeypatch):
    monkeypatch.setattr(security, "MAX_TEXT_BODY_BYTES", 1000)
    monkeypatch.setattr(security, "MAX_FILE_BODY_BYTES", 1000)
    headers = {"Content-Type": "application/json"}
    body = b'{"text": "' + b"A" * 2000 + b'"}'
    assert client.post("/api/analyze/text", content=body, headers=headers).status_code == 413
    chunks = (body[i:i + 100] for i in range(0, len(body), 100))
    assert client.post("/api/analyze/text", content=chunks, headers=headers).status_code == 413
    res = client.post("/api/analyze/file", files={"file": ("a.log", b"A" * 2000)})
    assert res.status_code == 413


def test_validation_errors_do_not_echo_the_log(client):
    res = client.post("/api/analyze/text", json={"text": ["private log line"]})
    assert res.status_code == 422
    assert "private" not in res.text


def test_other_websites_cannot_request_analysis(client):
    files = {"file": ("a.log", b"x")}
    for origin in ("https://evil.example", "null"):
        assert client.post("/api/analyze/file", files=files, headers={"Origin": origin}).status_code == 403
    same = client.post("/api/analyze/file", files=files, headers={"Origin": "http://localhost"})
    assert same.status_code == 200


def test_unknown_host_names_are_refused(client):
    assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 400


def test_api_docs_are_off_by_default(client):
    assert {client.get(p).status_code for p in ("/docs", "/redoc", "/openapi.json")} == {404}


def test_too_much_queued_work_is_refused(monkeypatch):
    monkeypatch.setattr(work, "_pending", work.MAX_PENDING)
    with pytest.raises(HTTPException) as error:
        asyncio.run(work.run_heavy(len, ""))
    assert error.value.status_code == 503
