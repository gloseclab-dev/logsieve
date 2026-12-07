"""Streaming parser for Linux auth.log / secure SSH and sudo logs."""

from __future__ import annotations

from datetime import datetime, timezone
import re

from logsieve.models import LogEvent

_SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)|"
    r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<service>[a-zA-Z0-9_.\-/]+)(?:\[\d+\])?:\s+"
    r"(?P<message>.+)$"
)

_SSH_FAILED_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+\d+)?"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+\d+)?"
)
_SSH_INVALID_USER_RE = re.compile(
    r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)
_SSH_DISCONNECT_RE = re.compile(
    r"(?:Connection closed|Disconnected)\s+by\s+(?:authenticating|invalid)\s+user\s+(?P<user>\S+)\s+(?P<ip>\S+)"
)
_SSH_PROBE_RE = re.compile(
    r"Did not receive identification string from\s+(?P<ip>\S+)"
)
_SUDO_RE = re.compile(
    r"^(?P<user>\S+)\s*:\s*.*?(?:USER=(?P<target_user>\S+)\s*;\s*)?COMMAND=(?P<command>.+)$"
)


def _parse_syslog_timestamp(raw_ts: str) -> datetime:
    """Parse ISO-8601 or traditional BSD syslog timestamp to UTC."""
    text = raw_ts.strip()
    if text[0].isdigit():
        normalized = text.replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(normalized)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            pass

    current_year = datetime.now(timezone.utc).year
    compact = " ".join(text.split())
    try:
        dt = datetime.strptime(f"{current_year} {compact}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def parse_linux_auth_line(
    line: str,
    *,
    source_file: str = "",
    line_number: int = 0,
) -> LogEvent | None:
    """Parse a single Linux auth.log / secure syslog line."""
    stripped = line.rstrip("\r\n")
    if not stripped:
        return None
    prefix = _SYSLOG_PREFIX_RE.match(stripped)
    if not prefix:
        return None

    raw_ts = prefix.group("ts")
    timestamp = _parse_syslog_timestamp(raw_ts)
    service = prefix.group("service").lower()
    message = prefix.group("message")

    event_type = ""
    src_ip = ""
    username = ""
    command = ""
    extra: dict[str, str] = {"host": prefix.group("host")}

    if "sshd" in service:
        if m := _SSH_FAILED_RE.search(message):
            event_type = "ssh_failed"
            username = m.group("user")
            src_ip = m.group("ip")
            extra["auth_method"] = m.group("method")
            if m.group("invalid"):
                extra["invalid_user"] = "true"
        elif m := _SSH_ACCEPTED_RE.search(message):
            event_type = "ssh_accepted"
            username = m.group("user")
            src_ip = m.group("ip")
            extra["auth_method"] = m.group("method")
        elif m := _SSH_INVALID_USER_RE.search(message):
            event_type = "ssh_invalid_user"
            username = m.group("user")
            src_ip = m.group("ip")
        elif m := _SSH_DISCONNECT_RE.search(message):
            event_type = "ssh_disconnect"
            username = m.group("user")
            src_ip = m.group("ip")
        elif m := _SSH_PROBE_RE.search(message):
            event_type = "ssh_probe"
            src_ip = m.group("ip")
        else:
            return None
    elif "sudo" in service:
        if m := _SUDO_RE.search(message):
            event_type = "sudo"
            username = m.group("user")
            command = m.group("command").strip()
            src_ip = "127.0.0.1"
            if m.group("target_user"):
                extra["target_user"] = m.group("target_user")
        else:
            return None
    else:
        return None

    return LogEvent(
        timestamp=timestamp,
        raw_timestamp=raw_ts,
        src_ip=src_ip,
        source_file=source_file,
        line_number=line_number,
        log_format="auth",
        event_type=event_type,
        username=username,
        service=service,
        command=command,
        message=message,
        extra=extra,
        raw_line=stripped,
    )
