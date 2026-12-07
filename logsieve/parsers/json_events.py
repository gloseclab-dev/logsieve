"""Streaming parser for structured JSON / NDJSON log events."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any

from logsieve.models import LogEvent


def _first_present(payload: dict[str, Any], keys: tuple[str, ...], default: Any = "") -> Any:
    """Return the first non-None value matching any candidate key."""
    for key in keys:
        if key in payload and payload[key] is not None:
            return payload[key]
    return default


def _parse_json_timestamp(raw_val: Any) -> tuple[datetime, str]:
    """Parse ISO string or epoch timestamp into timezone-aware UTC datetime."""
    if isinstance(raw_val, (int, float)):
        try:
            ts = float(raw_val)
            if ts > 1e12:
                ts /= 1000.0
            return datetime.fromtimestamp(ts, tz=timezone.utc), str(raw_val)
        except (ValueError, OSError, OverflowError):
            return datetime.now(timezone.utc), str(raw_val)

    text = str(raw_val or "").strip()
    if not text:
        now = datetime.now(timezone.utc)
        return now, now.isoformat()

    normalized = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt, text
    except ValueError:
        return datetime.now(timezone.utc), text


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def parse_json_line(
    line: str,
    *,
    source_file: str = "",
    line_number: int = 0,
) -> LogEvent | None:
    """Parse a single JSON/NDJSON line safely, ignoring malformed lines."""
    stripped = line.strip()
    if not stripped or not stripped.startswith("{"):
        return None
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    raw_ts = _first_present(data, ("timestamp", "@timestamp", "ts", "time", "date"), "")
    timestamp, raw_ts_str = _parse_json_timestamp(raw_ts)

    src_ip = str(
        _first_present(
            data,
            ("src_ip", "source_ip", "ip", "client_ip", "remote_addr", "remote_ip"),
            "0.0.0.0",
        )
    )
    raw_path = str(_first_present(data, ("path", "uri", "url", "request_uri", "request_path"), ""))
    raw_query = str(_first_present(data, ("query", "query_string"), ""))
    if "?" in raw_path and not raw_query:
        raw_path, raw_query = raw_path.split("?", 1)

    method = str(_first_present(data, ("method", "http_method", "verb"), "")).upper()
    status = _safe_int(_first_present(data, ("status", "status_code", "code"), 0))
    bytes_sent = _safe_int(_first_present(data, ("bytes_sent", "bytes", "body_bytes_sent"), 0))
    referer = str(_first_present(data, ("referer", "referrer"), ""))
    user_agent = str(_first_present(data, ("user_agent", "ua", "agent"), ""))
    event_type = str(_first_present(data, ("event_type", "event", "action", "type"), "json_event"))
    username = str(_first_present(data, ("username", "user", "actor"), ""))
    service = str(_first_present(data, ("service", "app", "program"), ""))
    command = str(_first_present(data, ("command", "cmd"), ""))
    message = str(_first_present(data, ("message", "msg", "detail"), ""))

    return LogEvent(
        timestamp=timestamp,
        raw_timestamp=raw_ts_str,
        src_ip=src_ip,
        source_file=source_file,
        line_number=line_number,
        log_format="jsonl",
        method=method,
        path=raw_path,
        query=raw_query,
        status=status,
        bytes_sent=bytes_sent,
        referer=referer,
        user_agent=user_agent,
        event_type=event_type,
        username=username,
        service=service,
        command=command,
        message=message,
        extra=data,
        raw_line=stripped,
    )
