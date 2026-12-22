"""JSON and gzip input tests."""

from __future__ import annotations

import asyncio
import gzip
import json
import os
from pathlib import Path

os.environ["AI_PROVIDER"] = "heuristic"

import pytest
from fastapi import HTTPException

from backend.agent import analyze_logs
from backend.json_logs import expand_json, parse_record
from backend.main import read_log_bytes
from backend.security import MAX_UPLOAD_BYTES

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


@pytest.fixture(autouse=True)
def heuristic(monkeypatch):
    monkeypatch.setenv("AI_PROVIDER", "heuristic")


def analyze(text: str) -> dict:
    return asyncio.run(analyze_logs(text))


def titles(result: dict) -> list[str]:
    return [e["event_title"] for e in result["timeline"]]


def test_json_sample_is_correlated():
    text = (SAMPLES / "sample_app.jsonl").read_text()
    result = analyze(text)
    assert titles(result) == [
        "SQL injection attempt",
        "Brute-force login attempts",
        "Successful login after repeated failures",
        "Admin endpoint access",
        "Suspicious remote download",
    ]
    assert "203.0.113.60 logged in as alice after 5 failed attempts" in result["summary"]
    # Evidence is the original record, not the converted text.
    assert result["timeline"][0]["evidence"] == [text.splitlines()[2]]


def test_array_and_lines_give_the_same_timeline():
    text = (SAMPLES / "sample_app.jsonl").read_text()
    array = json.dumps([json.loads(line) for line in text.splitlines()], indent=2)
    as_lines, as_array = analyze(text), analyze(array)
    assert as_array["lines_analyzed"] == as_lines["lines_analyzed"] == 12
    assert titles(as_array) == titles(as_lines)


def test_nginx_json_and_escaped_quotes():
    record = {
        "time_local": "15/Nov/2026:09:00:00 +0000", "remote_addr": "1.2.3.4",
        "request": 'GET /?q="><script> HTTP/1.1', "status": "200",
    }
    event = analyze(json.dumps(record))["timeline"][0]
    assert event["event_title"] == "Cross-site scripting (XSS) attempt"
    assert (event["source_ip"], event["timestamp"]) == ("1.2.3.4", "15/Nov/2026:09:00:00")
    assert "answered 200" in event["description"]


def test_docker_wrapped_text_and_json():
    ssh = "Failed password for root from 1.2.3.4 port 1 ssh2\n"
    inner = json.dumps({"client_ip": "5.6.7.8", "method": "GET", "path": "/.env", "status": 200})
    lines = [
        json.dumps({"log": log, "stream": "stdout", "time": "2026-11-15T09:00:00.5Z"})
        for log in (ssh, inner)
    ]
    events = analyze("\n".join(lines))["timeline"]
    assert [(e["event_title"], e["source_ip"]) for e in events] == [
        ("Failed login", "1.2.3.4"), ("Sensitive file probe", "5.6.7.8"),
    ]


def test_cloudtrail_console_login_takeover():
    records = [
        {
            "eventTime": f"2026-11-15T09:00:0{i}Z", "eventName": "ConsoleLogin",
            "sourceIPAddress": "1.2.3.4", "userIdentity": {"userName": "ops"},
            "responseElements": {"ConsoleLogin": "Success" if i == 5 else "Failure"},
        }
        for i in range(6)
    ]
    result = analyze(json.dumps({"Records": records}))
    assert titles(result) == [
        "Brute-force login attempts", "Successful login after repeated failures",
    ]
    assert result["lines_analyzed"] == 6


@pytest.mark.parametrize(
    "value", [1794733200, 1794733200.25, 1794733200000, "1794733200000000", 1794733200000000000]
)
def test_unix_times_in_any_unit(value):
    assert parse_record(json.dumps({"ts": value})).text == "2026-11-15T09:00:00Z"


def test_source_ip_is_not_guessed_from_attacker_controlled_fields():
    record = {"method": "GET", "path": "/.env", "status": 200, "user_agent": "8.8.8.8"}
    assert analyze(json.dumps(record))["timeline"][0]["source_ip"] == "N/A"


@pytest.mark.parametrize("text", ["{broken", "[1, 2, null]", "{}", "[" * 100_000, '{"a":' * 50_000])
def test_odd_json_does_not_crash(text):
    assert analyze(text)["overall_risk"] == "Low"


def test_plain_text_is_untouched():
    assert expand_json("[error] plain line\nsecond") == "[error] plain line\nsecond"


def test_gzip_is_unpacked_including_joined_files():
    data = gzip.compress(b"first\n") + gzip.compress(b"second\n")
    assert read_log_bytes(data, "syslog.2.gz") == b"first\nsecond\n"


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"not gzip", "valid .gz"),
        (gzip.compress(b"x" * 1000)[:-12], "valid .gz"),
        (gzip.compress(b"\0" * (MAX_UPLOAD_BYTES + 1)), "5 MB"),
    ],
)
def test_bad_or_oversized_gzip_is_rejected(data, message):
    with pytest.raises(HTTPException) as error:
        read_log_bytes(data, "x.log.gz")
    assert error.value.status_code == 400
    assert message in error.value.detail
