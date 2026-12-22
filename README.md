# LogTrace

**Turn raw logs into an incident timeline.** Drop in a web, SSH, JSON or Windows event log, and LogTrace shows what the attacker did, in order, with the matching log lines and what to do next.

It is a lightweight, local alternative to an ELK stack for quick log investigations: one command, no database, no API key. It works offline and analyzes one file at a time, so it does not replace ELK for collecting and searching logs continuously.

![Timeline of a Windows account takeover: failed logins, a successful login, then an encoded PowerShell command with its decoded text](docs/timeline.png)

## What it finds

LogTrace connects related events instead of only listing suspicious lines. If an address fails to log in six times and then succeeds, that is reported as a likely account takeover, and what the account does next is ranked higher.

| Area | Examples |
| :--- | :--- |
| Logins | Brute force, success after repeated failures, direct root login, Remote Desktop from the internet |
| Web attacks | SQL injection, cross-site scripting, path traversal, probes for secrets and admin pages, including URL-encoded payloads |
| Linux hosts | Password file access, suspicious downloads and commands |
| Windows | New accounts, admin group changes, suspicious services and scheduled tasks, credential dumping, deleted backups, disabled Defender, cleared logs |

Web attacks that the server rejected are ranked below ones it answered.

## Search and statistics

Search every line of the log, not only the ones a rule matched. Use `"quotes"` for a phrase and `-word` to leave lines out. LogTrace also counts the top source addresses, users, URLs, status codes, user agents and Windows event IDs; select any of them to see its lines.

When an event contains encoded text, such as a PowerShell `-enc` command or a URL-encoded attack, the readable version is shown below the evidence.

![Search results for a login page, above the top addresses, URLs and status codes](docs/search.png)

## Supported logs

| Format | Notes |
| :--- | :--- |
| Text (`.log`, `.txt`, `.csv`) | Apache and nginx access logs, SSH, sudo and syslog |
| JSON (`.json`, `.jsonl`, `.ndjson`) | One record per line, arrays, or wrapped lists such as CloudTrail. Knows common field names from nginx, Docker, journald, Elastic and application logs |
| Windows (`.evtx`) | Security, System, Sysmon, PowerShell and Defender logs, on any operating system |
| Compressed (`.gz`) | Any of the above |

Files can be up to 5 MB, or 32 MB for `.evtx`, measured after unpacking.

## Quick start

### Docker

Works on Linux, and on Windows or macOS with Docker Desktop:

```bash
git clone https://github.com/IdoTzury/LogTrace.git
cd LogTrace
docker compose up --build
```

Open <http://localhost:8000> and click **Sample: Windows**, then **Build timeline**. To use another port, put `PORT=9000` in a file named `.env` first.

![Start page with a file drop area, a text box and sample logs](docs/ui.png)

### Python 3.10 or newer

```bash
git clone https://github.com/IdoTzury/LogTrace.git
cd LogTrace
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn backend.main:app --port 8000
```

Open <http://localhost:8000>. On Windows, use `.venv\Scripts\` instead of `.venv/bin/`.

## Reports

Export the result as a printable HTML report, a PDF (through your browser's print dialog), Markdown or JSON. Reports include the summary, recommended next steps, source addresses and the full timeline with evidence.

![Incident report with a summary, recommended next steps and source addresses](docs/report.png)

## Optional: AI analysis

LogTrace can use Gemini or OpenAI instead of its built-in rules. Copy `.env.example` to `.env`, set `AI_PROVIDER` and add your key.

> [!WARNING]
> With AI analysis on, your log content is sent to Google or OpenAI. Logs often contain names, addresses and secrets. Keep `AI_PROVIDER=heuristic` for logs that must stay on your computer.

If the AI service fails, or the log is over about 1 MB, LogTrace uses its built-in rules and says so in the summary. AI results don't include evidence lines.

## Limits

- The rules only find known patterns. A clean result does not prove that nothing happened.
- Normal admin work, such as creating a user, appears as a warning.
- Windows command detection needs Sysmon, PowerShell script block logging, or process auditing with command lines. Many PCs have none of these on by default.
- There is no login. Docker makes the app reachable only from your own computer; add authentication before exposing it to others.

## API

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Health check |
| `GET` | `/api/sample?name=apache` | A sample log: `apache`, `ssh`, `json`, `windows` or `ctf` |
| `POST` | `/api/analyze/text` | Analyze text sent as `{"text": "..."}`, with an optional `flag_prefix` |
| `POST` | `/api/analyze/file` | Analyze an uploaded file sent as the form field `file`, with an optional `flag_prefix` |
| `POST` | `/api/search` | Search a recent log with `{"log_id": "...", "query": "..."}`. The analysis result contains the `log_id` |

```bash
curl -F "file=@samples/sample_ssh.log" http://localhost:8000/api/analyze/file
```

## Security

The three most recent logs are kept in memory for searching, and LogTrace never writes them to disk. Stop the app to clear them.

Uploaded logs are treated as hostile input. LogTrace limits upload and unpacked sizes, never renders log content as HTML, escapes it in reports, and marks it as untrusted data in AI prompts. It also sets a Content Security Policy, limits how often analysis can be requested, and refuses requests from other websites or unknown host names (see `ALLOWED_HOSTS` in `.env.example`). The Docker container runs as a non-root user with a read-only file system.

## Development

```bash
.venv/bin/pip install -r requirements-dev.txt
AI_PROVIDER=heuristic .venv/bin/python -m pytest
```

The report tests also need Node.js and are skipped without it.

| File | Purpose |
| :--- | :--- |
| `backend/detection.py` | Detection rules and event correlation |
| `backend/windows_events.py` | `.evtx` reading and Windows rules |
| `backend/json_logs.py` | JSON field mapping |
| `backend/flags.py` | Flag search, and decoding of evidence |
| `backend/search.py`, `backend/stats.py` | Whole-log search and statistics |
| `backend/recommendations.py` | Recommended next steps |
| `backend/agent.py` | AI providers and fallback |
| `backend/main.py`, `backend/security.py` | API, limits and security headers |
| `frontend/` | Web page and report builder, in plain JavaScript |

Built with FastAPI and plain JavaScript. `.evtx` parsing uses [evtx](https://github.com/omerbenamram/evtx).

## License

[MIT](LICENSE). The sample logs in `tests/fixtures/` have their own license, noted there. The fonts in `frontend/fonts/` use the SIL Open Font License.
