"""FastAPI entrypoint for Automated Log Forensics & Incident Timeline Builder."""

from __future__ import annotations

import gzip
import os
import zlib
from io import BytesIO
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.agent import analyze_logs
from backend.models import (
    FLAG_PREFIX_PATTERN,
    AnalysisResult,
    AnalyzeTextRequest,
    SearchRequest,
    SearchResult,
)
from backend.search import search
from backend.security import (
    MAX_EVTX_BYTES,
    MAX_UPLOAD_BYTES,
    BodyLimitMiddleware,
    RateLimitMiddleware,
    SameOriginMiddleware,
    SecurityHeadersMiddleware,
    is_probably_text_upload,
)
from backend.windows_events import evtx_to_json_lines
from backend.work import run_heavy

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend"
SAMPLES = ROOT / "samples"

load_dotenv(ROOT / ".env")

ALLOWED_EXTENSIONS = {".log", ".txt", ".csv", ".json", ".jsonl", ".ndjson", ".evtx", ".gz"}
ALLOWED_SAMPLE_NAMES = frozenset({"apache", "ssh", "json", "windows", "ctf"})

# Restrict CORS to local demo origins (no wildcard + credentials).
_DEFAULT_ORIGINS = (
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://127.0.0.1:5500",
    "http://localhost:5500",
)
_cors_env = os.getenv("CORS_ALLOW_ORIGINS", "").strip()
ALLOW_ORIGINS = [o.strip() for o in _cors_env.split(",") if o.strip()] or list(_DEFAULT_ORIGINS)

# Refusing unknown host names stops DNS rebinding, where another website points its own name here.
ALLOWED_HOSTS = [
    h.strip() for h in os.getenv("ALLOWED_HOSTS", "").split(",") if h.strip()
] or ["localhost", "127.0.0.1"]
API_DOCS = os.getenv("ENABLE_API_DOCS", "0") == "1"

app = FastAPI(
    title="Log Forensics Timeline Builder",
    description="AI-assisted DFIR log analysis and chronological incident timeline.",
    version="1.1.0",
    docs_url="/docs" if API_DOCS else None,
    redoc_url="/redoc" if API_DOCS else None,
    openapi_url="/openapi.json" if API_DOCS else None,
)

# Middleware is applied in reverse add-order (last added = outermost).
app.add_middleware(BodyLimitMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(SameOriginMiddleware, allowed_origins=ALLOW_ORIGINS)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOW_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Accept"],
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
app.add_middleware(SecurityHeadersMiddleware)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    """Say what is wrong without echoing the submitted log back."""
    detail = [{"loc": e["loc"], "msg": e["msg"], "type": e["type"]} for e in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": detail})


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    """Avoid leaking stack traces / secrets to clients (OWASP A09 / misconfig)."""
    return JSONResponse(status_code=500, content={"detail": "Internal server error."})


@app.get("/api/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/sample")
async def get_sample(name: str = "apache") -> dict[str, str]:
    key = name.strip().lower()
    if key not in ALLOWED_SAMPLE_NAMES:
        raise HTTPException(status_code=404, detail="Sample not found. Use name=apache, ssh, json, windows or ctf.")
    mapping = {
        "apache": SAMPLES / "sample_apache.log",
        "ssh": SAMPLES / "sample_ssh.log",
        "json": SAMPLES / "sample_app.jsonl",
        "windows": SAMPLES / "sample_windows.jsonl",
        "ctf": SAMPLES / "sample_ctf.log",
    }
    path = mapping[key]
    # Defense-in-depth: ensure resolved path stays under samples/
    resolved = path.resolve()
    if not str(resolved).startswith(str(SAMPLES.resolve())) or not resolved.is_file():
        raise HTTPException(status_code=404, detail="Sample not found.")
    return {"name": key, "content": resolved.read_text(encoding="utf-8", errors="replace")}


def is_evtx_name(filename: str) -> bool:
    return filename.lower().removesuffix(".gz").endswith(".evtx")


def size_limit(filename: str) -> int:
    return MAX_EVTX_BYTES if is_evtx_name(filename) else MAX_UPLOAD_BYTES


def read_log_bytes(data: bytes, filename: str) -> bytes:
    """Unpack .gz uploads, applying the size limit to the unpacked data."""
    if not filename.lower().endswith(".gz"):
        return data
    limit = size_limit(filename)
    try:
        with gzip.open(BytesIO(data)) as archive:
            # Reading one byte past the limit is enough to detect a decompression bomb.
            unpacked = archive.read(limit + 1)
    except (OSError, EOFError, zlib.error):
        raise HTTPException(status_code=400, detail="File is not a valid .gz archive.") from None
    if len(unpacked) > limit:
        raise HTTPException(status_code=400, detail=f"Unpacked file exceeds {limit // 2**20} MB limit.")
    return unpacked


@app.post("/api/analyze/text", response_model=AnalysisResult)
async def analyze_text(payload: AnalyzeTextRequest) -> AnalysisResult:
    result = await analyze_logs(payload.text, flag_prefix=payload.flag_prefix)
    return AnalysisResult(**result)


@app.post("/api/analyze/file", response_model=AnalysisResult)
async def analyze_file(
    file: UploadFile = File(...),
    flag_prefix: str = Form("", max_length=32, pattern=FLAG_PREFIX_PATTERN),
) -> AnalysisResult:
    filename = Path(file.filename or "upload.log").name  # drop any path components
    suffix = Path(filename).suffix.lower()
    if suffix not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{suffix}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
        )

    if not is_probably_text_upload(file.content_type, filename):
        raise HTTPException(status_code=400, detail="Upload must be a text-based log file.")

    # Stream with a hard cap to avoid loading oversized bodies into memory twice.
    limit = size_limit(filename)
    chunks: list[bytes] = []
    total = 0
    while True:
        piece = await file.read(64 * 1024)
        if not piece:
            break
        total += len(piece)
        if total > limit:
            raise HTTPException(status_code=400, detail=f"File exceeds {limit // 2**20} MB limit.")
        chunks.append(piece)

    raw_bytes = await run_heavy(read_log_bytes, b"".join(chunks), filename)
    if not raw_bytes.strip():
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    if is_evtx_name(filename):
        try:
            text, damaged = await run_heavy(evtx_to_json_lines, raw_bytes)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        note = f"{damaged} section(s) of the event log could not be read: unused space or damage." if damaged else ""
        return AnalysisResult(**await analyze_logs(text, note, flag_prefix))

    # Reject NUL-heavy binary payloads pretending to be logs.
    if raw_bytes.count(b"\x00") > 0:
        raise HTTPException(status_code=400, detail="Binary content is not allowed in log uploads.")

    text = raw_bytes.decode("utf-8-sig", errors="replace")
    result = await analyze_logs(text, flag_prefix=flag_prefix)
    return AnalysisResult(**result)


# POST keeps search terms out of URLs and access logs.
@app.post("/api/search", response_model=SearchResult)
async def search_log(payload: SearchRequest) -> SearchResult:
    result = await run_heavy(search, payload.log_id, payload.query, payload.offset)
    if result is None:
        raise HTTPException(status_code=404, detail="This log is no longer in memory. Analyze it again to search it.")
    return SearchResult(**result)


if FRONTEND.exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND), name="assets")

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(FRONTEND / "index.html")
