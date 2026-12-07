"""Streaming parser for Apache & Nginx Common/Combined access logs."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from urllib.parse import urlsplit

from logsieve.models import LogEvent

_ACCESS_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+'
    r'(?P<ident>\S+)\s+'
    r'(?P<user>\S+)\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3}|-)\s+'
    r'(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)

_TS_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def _parse_access_timestamp(raw_ts: str) -> datetime:
    """Parse CLF/Combined timestamp into timezone-aware UTC datetime."""
    try:
        dt = datetime.strptime(raw_ts.strip(), _TS_FORMAT)
        return dt.astimezone(timezone.utc)
    except ValueError:
        try:
            dt = datetime.strptime(raw_ts.strip(), "%d/%b/%Y:%H:%M:%S")
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return datetime.now(timezone.utc)


def _split_request(raw_request: str) -> tuple[str, str, str]:
    """Extract (method, path, query) from the HTTP request line."""
    parts = raw_request.strip().split()
    if not parts:
        return "", "", ""
    if len(parts) == 1:
        parsed = urlsplit(parts[0])
        return "", parsed.path or parts[0], parsed.query
    method = parts[0].upper()
    target = parts[1]
    if "?" in target:
        path, query = target.split("?", 1)
    else:
        path, query = target, ""
    return method, path, query


def parse_web_access_line(
    line: str,
    *,
    source_file: str = "",
    line_number: int = 0,
    log_format: str = "nginx",
) -> LogEvent | None:
    """Parse a single Common or Combined Apache/Nginx access log line."""
    stripped = line.rstrip("\r\n")
    if not stripped:
        return None
    match = _ACCESS_LOG_RE.match(stripped)
    if not match:
        return None

    raw_ts = match.group("timestamp")
    method, path, query = _split_request(match.group("request"))
    raw_status = match.group("status")
    raw_bytes = match.group("bytes")
    status = int(raw_status) if raw_status.isdigit() else 0
    bytes_sent = int(raw_bytes) if raw_bytes.isdigit() else 0
    remote_user = match.group("user")
    username = "" if remote_user == "-" else remote_user
    referer = match.group("referer") or ""
    user_agent = match.group("user_agent") or ""

    return LogEvent(
        timestamp=_parse_access_timestamp(raw_ts),
        raw_timestamp=raw_ts,
        src_ip=match.group("ip"),
        source_file=source_file,
        line_number=line_number,
        log_format=log_format,
        method=method,
        path=path,
        query=query,
        status=status,
        bytes_sent=bytes_sent,
        referer="" if referer == "-" else referer,
        user_agent="" if user_agent == "-" else user_agent,
        event_type="web_access",
        username=username,
        raw_line=stripped,
    )
