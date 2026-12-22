"""Log preprocessing: noise filtering and chunking for LLM context limits."""

from __future__ import annotations

# Soft limit so chunks stay within typical model context windows
DEFAULT_MAX_CHARS = 48_000
DEFAULT_MAX_LINES = 800


def clean_log_text(raw: str) -> str:
    """Strip empty lines and excessive whitespace while preserving log content."""
    lines = []
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped:
            lines.append(stripped)
    return "\n".join(lines)


def count_non_empty_lines(raw: str) -> int:
    return sum(1 for line in raw.splitlines() if line.strip())


def chunk_log(
    text: str,
    max_chars: int = DEFAULT_MAX_CHARS,
    max_lines: int = DEFAULT_MAX_LINES,
) -> list[str]:
    """Split cleaned logs into overlapping-safe chunks by line count / char budget."""
    lines = text.splitlines()
    if not lines:
        return []

    chunks: list[str] = []
    current: list[str] = []
    current_chars = 0

    for line in lines:
        line_len = len(line) + 1
        would_exceed = (
            current
            and (
                len(current) >= max_lines
                or current_chars + line_len > max_chars
            )
        )
        if would_exceed:
            chunks.append("\n".join(current))
            current = []
            current_chars = 0
        current.append(line)
        current_chars += line_len

    if current:
        chunks.append("\n".join(current))

    return chunks
