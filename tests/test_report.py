"""Report tests. The report is built in the browser, so these run its code with Node.js."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from backend.agent import analyze_logs
from backend.recommendations import recommend

ROOT = Path(__file__).resolve().parent.parent
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")


def build(result: dict) -> dict:
    script = (
        "const r = require(process.argv[1]);"
        "const d = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
        "console.log(JSON.stringify({html: r.toHtml(d, new Date(0)), md: r.toMarkdown(d),"
        " ips: r.sources(d).map((s) => s.ip)}));"
    )
    done = subprocess.run(
        ["node", "-e", script, str(ROOT / "frontend" / "report.js")],
        input=json.dumps(result), capture_output=True, text=True, check=True, timeout=30,
    )
    return json.loads(done.stdout)


def analyze_sample(monkeypatch, name: str) -> dict:
    monkeypatch.setenv("AI_PROVIDER", "heuristic")
    return asyncio.run(analyze_logs((ROOT / "samples" / name).read_text()))


def test_recommendations_start_with_containment(monkeypatch):
    steps = analyze_sample(monkeypatch, "sample_windows.jsonl")["recommendations"]
    assert "compromised" in steps[0]
    assert any("backups" in s for s in steps)
    assert not any("parameterized" in s for s in steps)


def test_info_events_need_no_action():
    assert recommend([{"severity": "Info", "event_title": "Failed login"}]) == []


@needs_node
def test_report_contents(monkeypatch):
    result = analyze_sample(monkeypatch, "sample_apache.log")
    report = build(result)
    assert report["ips"][0] == "192.168.1.55"  # the most severe source comes first
    for text in (report["html"], report["md"]):
        assert "203.0.113.44" in text
        assert result["recommendations"][0] in text


@needs_node
def test_report_never_contains_markup_from_logs():
    evil = "<img src=x onerror=alert(1)>\"'"
    event = {k: evil for k in ("timestamp", "severity", "source_ip", "event_title", "description")}
    report = build({
        "summary": evil, "overall_risk": evil, "provider_used": evil, "lines_analyzed": evil,
        "suspicious_events": evil, "recommendations": [evil], "timeline": [{**event, "evidence": [evil], "decoded": [{"encoding": evil, "text": evil}]}],
    })
    assert "<img" not in report["html"] and "<img" not in report["md"]
    assert 'class="Info"' in report["html"]


@needs_node
def test_empty_report():
    report = build({"summary": "Nothing", "overall_risk": "Low", "timeline": []})
    assert "No suspicious events" in report["html"]
    assert "Source addresses" not in report["html"]


@needs_node
def test_analyzer_names_are_plain_words():
    base = {"summary": "", "overall_risk": "Low", "timeline": []}
    assert "built-in rules</dd>" in build({**base, "provider_used": "heuristic"})["html"]
    fallback = build({**base, "provider_used": "heuristic(fallback-from-gemini)"})["html"]
    assert "built-in rules (gemini was unavailable)" in fallback
