"""Chronological per-IP attack chain correlation and risk scoring engine."""

from __future__ import annotations

from collections import defaultdict
from typing import Iterable
import uuid

from logsieve.hunters.anomaly import AnomalyDetector
from logsieve.hunters.rules import evaluate_event_rules
from logsieve.models import (
    AttackStage,
    AttackerProfile,
    Finding,
    InvestigationResult,
    LogEvent,
    utc_now,
)

_CATEGORY_TO_STAGE = {
    "recon": "Reconnaissance",
    "bruteforce": "Credential Access",
    "sqli": "Exploit Attempt",
    "xss": "Exploit Attempt",
    "lfi": "Exploit Attempt",
    "rce": "Exploit Attempt",
    "webshell": "Post-Exploit / WebShell",
}


def _score_to_severity(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def compute_risk_score(findings: list[Finding], attack_chain: list[AttackStage]) -> int:
    """Compute a bounded 0-100 risk score from findings, diversity, and chain progression."""
    if not findings:
        return 0

    best_by_rule: dict[str, int] = {}
    repeat_counts: dict[str, int] = defaultdict(int)
    categories: set[str] = set()

    for f in findings:
        categories.add(f.category)
        repeat_counts[f.rule_id] += 1
        if f.score_weight > best_by_rule.get(f.rule_id, 0):
            best_by_rule[f.rule_id] = f.score_weight

    base_score = sum(best_by_rule.values())
    # Small bounded volume bonus for repeated attempts per rule
    volume_bonus = sum(min(count - 1, 5) * 2 for count in repeat_counts.values())
    # Multi-category tactic diversity bonus
    diversity_bonus = max(0, len(categories) - 1) * 8

    # Multi-stage progression bonus (e.g., Recon -> Exploit -> Post-Exploit 200 OK)
    stages = {s.stage for s in attack_chain}
    chain_bonus = 0
    if len(stages) >= 2:
        chain_bonus += 10
    if any("Post-Exploit" in s for s in stages):
        chain_bonus += 15

    total = base_score + volume_bonus + diversity_bonus + chain_bonus
    return max(0, min(100, int(total)))


def _reconstruct_attack_chain(
    events: list[LogEvent],
    findings: list[Finding],
) -> list[AttackStage]:
    """Reconstruct chronological attack stages for a single source IP."""
    findings_by_line: dict[tuple[str, int], list[Finding]] = defaultdict(list)
    for f in findings:
        findings_by_line[(f.source_file, f.line_number)].append(f)

    chain: list[AttackStage] = []
    saw_recon_or_exploit = False

    for ev in events:
        ev_findings = findings_by_line.get((ev.source_file, ev.line_number), [])
        for f in ev_findings:
            stage_name = _CATEGORY_TO_STAGE.get(f.category, "Suspicious Activity")
            if f.category in ("recon", "sqli", "xss", "lfi", "rce"):
                saw_recon_or_exploit = True

            if f.rule_id == "LSV-ANOM-SSHSUC":
                stage_name = "Post-Exploit / Compromised Access"

            chain.append(
                AttackStage(
                    stage=stage_name,
                    timestamp=f.timestamp,
                    description=f"{f.title}: {f.indicator}",
                    category=f.category,
                    status=ev.status,
                    rule_id=f.rule_id,
                )
            )

            # Check for 200 OK on exploit/webshell/sensitive recon indicator
            if ev.status == 200 and f.category in ("webshell", "rce", "sqli", "lfi", "recon"):
                chain.append(
                    AttackStage(
                        stage="Post-Exploit Indicator (200 OK)",
                        timestamp=ev.timestamp,
                        description=f"HTTP 200 returned on {ev.method} {ev.path} following {f.category} indicator",
                        category=f.category,
                        status=200,
                        rule_id=f.rule_id,
                    )
                )

        # Also detect subsequent 200 OK to sensitive/admin paths after prior recon/exploit
        if (
            not ev_findings
            and saw_recon_or_exploit
            and ev.status == 200
            and ev.path
            and any(tok in ev.path.lower() for tok in ("/admin", "/shell", "/upload", "/.env", "/.git", "/backup"))
        ):
            chain.append(
                AttackStage(
                    stage="Post-Exploit Indicator (200 OK)",
                    timestamp=ev.timestamp,
                    description=f"HTTP 200 access to {ev.method} {ev.path} after earlier recon/exploit activity",
                    category="post_exploit",
                    status=200,
                    rule_id="LSV-CORR-200",
                )
            )

    return chain


def run_investigation(
    events: Iterable[LogEvent],
    *,
    targets: list[str] | None = None,
    hunt_category: str = "all",
    min_score: int = 30,
    target_ip: str | None = None,
    investigation_id: str | None = None,
) -> InvestigationResult:
    """Analyze a stream of LogEvents, correlate per-IP chains, and build InvestigationResult."""
    all_events: list[LogEvent] = []
    format_counts: dict[str, int] = defaultdict(int)

    for ev in events:
        if target_ip and ev.src_ip != target_ip:
            continue
        all_events.append(ev)
        format_counts[ev.log_format] += 1

    # Sort chronologically to ensure accurate temporal windowing across multiple files
    all_events.sort(key=lambda e: e.timestamp)

    detector = AnomalyDetector()
    events_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    findings_by_ip: dict[str, list[Finding]] = defaultdict(list)

    for ev in all_events:
        events_by_ip[ev.src_ip].append(ev)
        ev_findings = evaluate_event_rules(ev)
        anom_findings = detector.process(ev)
        combined = ev_findings + anom_findings
        if hunt_category != "all":
            combined = [f for f in combined if f.category == hunt_category]
        if combined:
            findings_by_ip[ev.src_ip].extend(combined)

    profiles: list[AttackerProfile] = []
    filtered_findings: list[Finding] = []
    ioc_ips: set[str] = set()
    ioc_paths: set[str] = set()
    ioc_uas: set[str] = set()
    ioc_users: set[str] = set()

    for ip, ip_findings in findings_by_ip.items():
        ip_events = events_by_ip[ip]
        chain = _reconstruct_attack_chain(ip_events, ip_findings)
        risk_score = compute_risk_score(ip_findings, chain)
        if risk_score < min_score:
            continue

        categories = sorted({f.category for f in ip_findings})
        mitre_ids = sorted({f.mitre_id for f in ip_findings})
        ip_iocs: list[str] = []

        for f in ip_findings:
            if f.event and f.event.path:
                target_path = f.event.path + (f"?{f.event.query}" if f.event.query else "")
                ioc_paths.add(target_path)
                if target_path not in ip_iocs:
                    ip_iocs.append(target_path)
            if f.event and f.event.user_agent:
                ioc_uas.add(f.event.user_agent)
            if f.event and f.event.username:
                ioc_users.add(f.event.username)

        ioc_ips.add(ip)
        filtered_findings.extend(ip_findings)

        profiles.append(
            AttackerProfile(
                src_ip=ip,
                risk_score=risk_score,
                severity=_score_to_severity(risk_score),
                first_seen=ip_events[0].timestamp,
                last_seen=ip_events[-1].timestamp,
                event_count=len(ip_events),
                finding_count=len(ip_findings),
                categories=categories,
                mitre_techniques=mitre_ids,
                attack_chain=chain,
                findings=ip_findings,
                iocs=ip_iocs[:25],
            )
        )

    profiles.sort(key=lambda p: (p.risk_score, p.finding_count), reverse=True)
    filtered_findings.sort(key=lambda f: f.timestamp)

    return InvestigationResult(
        investigation_id=investigation_id or uuid.uuid4().hex[:12],
        created_at=utc_now(),
        targets=targets or [],
        total_events=len(all_events),
        total_findings=len(filtered_findings),
        attacker_profiles=profiles,
        findings=filtered_findings,
        iocs={
            "ips": sorted(ioc_ips),
            "paths": sorted(ioc_paths),
            "user_agents": sorted(ioc_uas),
            "usernames": sorted(ioc_users),
        },
        format_counts=dict(format_counts),
    )


__all__ = [
    "AnomalyDetector",
    "compute_risk_score",
    "run_investigation",
]
