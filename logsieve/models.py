"""Core normalized data models for LogSieve v1.0."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(timezone.utc)


@dataclass
class LogEvent:
    """Normalized log event across web, auth, and structured JSON logs."""

    timestamp: datetime
    raw_timestamp: str
    src_ip: str
    source_file: str
    line_number: int
    log_format: str
    method: str = ""
    path: str = ""
    query: str = ""
    status: int = 0
    bytes_sent: int = 0
    referer: str = ""
    user_agent: str = ""
    event_type: str = ""
    username: str = ""
    service: str = ""
    command: str = ""
    message: str = ""
    extra: dict[str, Any] = field(default_factory=dict)
    raw_line: str = ""


@dataclass
class Finding:
    """Threat detection or anomaly finding linked to a log event."""

    rule_id: str
    title: str
    category: str
    severity: str
    score_weight: int
    mitre_id: str
    mitre_tactic: str
    mitre_name: str
    src_ip: str
    timestamp: datetime
    source_file: str
    line_number: int
    indicator: str
    description: str
    event: LogEvent | None = None


@dataclass
class AttackStage:
    """Single chronological stage in a reconstructed multi-stage attack chain."""

    stage: str
    timestamp: datetime
    description: str
    category: str
    status: int = 0
    rule_id: str = ""


@dataclass
class AttackerProfile:
    """Aggregated threat profile and risk score for a source IP."""

    src_ip: str
    risk_score: int
    severity: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    finding_count: int
    categories: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    attack_chain: list[AttackStage] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    iocs: list[str] = field(default_factory=list)


@dataclass
class InvestigationResult:
    """Complete output of a LogSieve threat hunting investigation."""

    investigation_id: str
    created_at: datetime
    targets: list[str]
    total_events: int
    total_findings: int
    attacker_profiles: list[AttackerProfile] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    iocs: dict[str, list[str]] = field(default_factory=dict)
    format_counts: dict[str, int] = field(default_factory=dict)
