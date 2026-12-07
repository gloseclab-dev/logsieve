"""Unified streaming log file and directory ingestion."""

from __future__ import annotations

import gzip
from pathlib import Path
from typing import Iterator

from logsieve.models import LogEvent
from logsieve.parsers.detector import detect_format
from logsieve.parsers.json_events import parse_json_line
from logsieve.parsers.linux_auth import parse_linux_auth_line
from logsieve.parsers.web_access import parse_web_access_line

VALID_FORMATS = ("auto", "nginx", "apache", "auth", "jsonl")
_SKIP_EXTENSIONS = {".db", ".sqlite", ".sqlite3", ".png", ".jpg", ".gif", ".zip", ".tar"}


def _is_gzip_file(path: Path) -> bool:
    """Detect gzip by extension or magic header."""
    if path.suffix.lower() == ".gz":
        return True
    try:
        with path.open("rb") as fh:
            return fh.read(2) == b"\x1f\x8b"
    except OSError:
        return False


def open_log_lines(path: str | Path) -> Iterator[tuple[int, str]]:
    """Stream (1-based line_number, line) from plain text or .gz log files."""
    file_path = Path(path)
    if _is_gzip_file(file_path):
        with gzip.open(file_path, mode="rt", encoding="utf-8", errors="replace") as fh:
            for idx, line in enumerate(fh, start=1):
                yield idx, line
    else:
        with file_path.open(mode="r", encoding="utf-8", errors="replace") as fh:
            for idx, line in enumerate(fh, start=1):
                yield idx, line


def _parse_line_for_format(
    line: str,
    fmt: str,
    *,
    source_file: str,
    line_number: int,
) -> LogEvent | None:
    if fmt in ("nginx", "apache"):
        return parse_web_access_line(
            line,
            source_file=source_file,
            line_number=line_number,
            log_format=fmt,
        )
    if fmt == "auth":
        return parse_linux_auth_line(
            line,
            source_file=source_file,
            line_number=line_number,
        )
    if fmt == "jsonl":
        return parse_json_line(
            line,
            source_file=source_file,
            line_number=line_number,
        )
    return None


def stream_file(
    path: str | Path,
    log_format: str = "auto",
) -> Iterator[LogEvent]:
    """Stream normalized LogEvent objects from a single log file."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Log file not found: {file_path}")
    if log_format not in VALID_FORMATS:
        raise ValueError(f"Unsupported log format: {log_format}")

    source_str = str(file_path)
    line_iter = open_log_lines(file_path)

    if log_format == "auto":
        buffered: list[tuple[int, str]] = []
        for idx, line in line_iter:
            buffered.append((idx, line))
            if len(buffered) >= 25:
                break
        detected = detect_format(line for _, line in buffered)
        for idx, line in buffered:
            event = _parse_line_for_format(
                line,
                detected,
                source_file=source_str,
                line_number=idx,
            )
            if event is not None:
                yield event
        for idx, line in line_iter:
            event = _parse_line_for_format(
                line,
                detected,
                source_file=source_str,
                line_number=idx,
            )
            if event is not None:
                yield event
    else:
        for idx, line in line_iter:
            event = _parse_line_for_format(
                line,
                log_format,
                source_file=source_str,
                line_number=idx,
            )
            if event is not None:
                yield event


def stream_directory(
    directory: str | Path,
    log_format: str = "auto",
) -> Iterator[LogEvent]:
    """Recursively stream normalized LogEvent objects from all log files in a directory."""
    root = Path(directory)
    if not root.is_dir():
        raise NotADirectoryError(f"Directory not found: {root}")

    files = sorted(
        p for p in root.rglob("*")
        if p.is_file() and p.suffix.lower() not in _SKIP_EXTENSIONS
    )
    for file_path in files:
        yield from stream_file(file_path, log_format=log_format)


__all__ = [
    "VALID_FORMATS",
    "detect_format",
    "open_log_lines",
    "parse_json_line",
    "parse_linux_auth_line",
    "parse_web_access_line",
    "stream_directory",
    "stream_file",
]
