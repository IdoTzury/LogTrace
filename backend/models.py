from typing import Literal

from pydantic import BaseModel, Field

from backend.security import MAX_TEXT_CHARS

# Letters, digits, "_" and "-", so it is always matched as plain text.
FLAG_PREFIX_PATTERN = r"^[A-Za-z0-9_-]*$"

Severity = Literal["Info", "Warning", "Critical"]
RiskLevel = Literal["Low", "Medium", "High", "Critical"]


class Decoded(BaseModel):
    encoding: str
    text: str


class TimelineEvent(BaseModel):
    timestamp: str
    severity: Severity
    source_ip: str = "N/A"
    event_title: str
    description: str
    evidence: list[str] = Field(default_factory=list)
    decoded: list[Decoded] = Field(default_factory=list)


class Flag(BaseModel):
    value: str
    line: int
    encoding: str
    excerpt: str


class Count(BaseModel):
    value: str
    count: int


class FieldStats(BaseModel):
    name: str
    unique: int
    top: list[Count]


class LogStats(BaseModel):
    first_time: str = ""
    last_time: str = ""
    fields: list[FieldStats] = Field(default_factory=list)


class AnalysisResult(BaseModel):
    summary: str
    overall_risk: RiskLevel
    timeline: list[TimelineEvent] = Field(default_factory=list)
    lines_analyzed: int = 0
    suspicious_events: int = 0
    provider_used: str = "heuristic"
    recommendations: list[str] = Field(default_factory=list)
    flags: list[Flag] = Field(default_factory=list)
    stats: LogStats = Field(default_factory=LogStats)
    log_id: str = ""


class AnalyzeTextRequest(BaseModel):
    text: str = Field(
        ...,
        min_length=1,
        max_length=MAX_TEXT_CHARS,
        description="Raw log text to analyze",
    )
    flag_prefix: str = Field("", max_length=32, pattern=FLAG_PREFIX_PATTERN)


class SearchRequest(BaseModel):
    log_id: str = Field(..., max_length=64)
    query: str = Field(..., min_length=1, max_length=500)
    offset: int = Field(0, ge=0)


class SearchMatch(BaseModel):
    line: int
    text: str


class SearchResult(BaseModel):
    total: int
    offset: int
    matches: list[SearchMatch]
