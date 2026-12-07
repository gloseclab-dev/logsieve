"""Report exporters supporting JSON, CSV, STIX 2.1, and Markdown."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import html
import io
import json
from pathlib import Path
from typing import Any
import uuid

from logsieve.models import AttackStage, AttackerProfile, Finding, InvestigationResult

EXPORT_FORMATS = ("json", "csv", "stix", "md")


def investigation_to_dict(result: InvestigationResult) -> dict[str, Any]:
    """Serialize an InvestigationResult into a JSON-compatible dictionary."""
    return {
        "tool": "LogSieve v1.0",
        "vendor": "GloSecLab (Ro0t_GSL)",
        "investigation_id": result.investigation_id,
        "created_at": result.created_at.isoformat(),
        "targets": result.targets,
        "summary": {
            "total_events": result.total_events,
            "total_findings": result.total_findings,
            "attacker_count": len(result.attacker_profiles),
            "format_counts": result.format_counts,
        },
        "attacker_profiles": [
            {
                "src_ip": p.src_ip,
                "risk_score": p.risk_score,
                "severity": p.severity,
                "first_seen": p.first_seen.isoformat(),
                "last_seen": p.last_seen.isoformat(),
                "event_count": p.event_count,
                "finding_count": p.finding_count,
                "categories": p.categories,
                "mitre_techniques": p.mitre_techniques,
                "attack_chain": [
                    {
                        "stage": s.stage,
                        "timestamp": s.timestamp.isoformat(),
                        "description": s.description,
                        "category": s.category,
                        "status": s.status,
                        "rule_id": s.rule_id,
                    }
                    for s in p.attack_chain
                ],
                "iocs": p.iocs,
            }
            for p in result.attacker_profiles
        ],
        "findings": [
            {
                "timestamp": f.timestamp.isoformat(),
                "src_ip": f.src_ip,
                "rule_id": f.rule_id,
                "title": f.title,
                "category": f.category,
                "severity": f.severity,
                "score_weight": f.score_weight,
                "mitre_id": f.mitre_id,
                "mitre_tactic": f.mitre_tactic,
                "mitre_name": f.mitre_name,
                "source_file": f.source_file,
                "line_number": f.line_number,
                "status": f.event.status if f.event else 0,
                "method": f.event.method if f.event else "",
                "path": (
                    f.event.path + (f"?{f.event.query}" if f.event.query else "")
                    if f.event
                    else ""
                ),
                "user_agent": f.event.user_agent if f.event else "",
                "indicator": f.indicator,
                "description": f.description,
            }
            for f in result.findings
        ],
        "iocs": result.iocs,
    }


def safe_json_for_html(payload: Any) -> str:
    """Serialize JSON safely for embedding inside HTML script tags."""
    raw = json.dumps(payload)
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _parse_iso(ts: str) -> datetime:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def db_record_to_investigation(record: dict[str, Any]) -> InvestigationResult:
    """Reconstruct an InvestigationResult from a TimelineDB.get_investigation() dict."""
    findings: list[Finding] = []
    for row in record.get("timeline_findings", []):
        findings.append(
            Finding(
                rule_id=str(row.get("rule_id", "")),
                title=str(row.get("title", "")),
                category=str(row.get("category", "")),
                severity=str(row.get("severity", "info")),
                score_weight=int(row.get("score_weight", 0)),
                mitre_id=str(row.get("mitre_id", "")),
                mitre_tactic=str(row.get("mitre_tactic", "")),
                mitre_name=str(row.get("mitre_name", "")),
                src_ip=str(row.get("src_ip", "")),
                timestamp=_parse_iso(str(row.get("timestamp", ""))),
                source_file=str(row.get("source_file", "")),
                line_number=int(row.get("line_number", 0)),
                indicator=str(row.get("indicator", "")),
                description=str(row.get("description", "")),
                event=None,
            )
        )

    profiles: list[AttackerProfile] = []
    for p in record.get("attacker_profiles", []):
        chain = [
            AttackStage(
                stage=str(s.get("stage", "")),
                timestamp=_parse_iso(str(s.get("timestamp", ""))),
                description=str(s.get("description", "")),
                category=str(s.get("category", "")),
                status=int(s.get("status", 0)),
                rule_id=str(s.get("rule_id", "")),
            )
            for s in p.get("attack_chain", [])
        ]
        src_ip = str(p.get("src_ip", ""))
        profiles.append(
            AttackerProfile(
                src_ip=src_ip,
                risk_score=int(p.get("risk_score", 0)),
                severity=str(p.get("severity", "info")),
                first_seen=_parse_iso(str(p.get("first_seen", ""))),
                last_seen=_parse_iso(str(p.get("last_seen", ""))),
                event_count=int(p.get("event_count", 0)),
                finding_count=int(p.get("finding_count", 0)),
                categories=list(p.get("categories", [])),
                mitre_techniques=list(p.get("mitre_techniques", [])),
                attack_chain=chain,
                findings=[f for f in findings if f.src_ip == src_ip],
                iocs=list(p.get("iocs", [])),
            )
        )

    return InvestigationResult(
        investigation_id=str(record["id"]),
        created_at=_parse_iso(str(record.get("created_at", ""))),
        targets=list(record.get("targets", [])),
        total_events=int(record.get("total_events", 0)),
        total_findings=int(record.get("total_findings", len(findings))),
        attacker_profiles=profiles,
        findings=findings,
        iocs={k: list(v) for k, v in record.get("iocs", {}).items()},
        format_counts={k: int(v) for k, v in record.get("format_counts", {}).items()},
    )


def _export_json(result: InvestigationResult) -> str:
    return json.dumps(investigation_to_dict(result), indent=2)


def _export_csv(result: InvestigationResult) -> str:
    score_map = {p.src_ip: p.risk_score for p in result.attacker_profiles}
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "timestamp",
            "src_ip",
            "risk_score",
            "severity",
            "category",
            "rule_id",
            "mitre_id",
            "title",
            "indicator",
            "source_file",
            "line_number",
            "description",
        ]
    )
    for f in result.findings:
        writer.writerow(
            [
                f.timestamp.isoformat(),
                f.src_ip,
                score_map.get(f.src_ip, f.score_weight),
                f.severity,
                f.category,
                f.rule_id,
                f.mitre_id,
                f.title,
                f.indicator,
                f.source_file,
                f.line_number,
                f.description,
            ]
        )
    return buf.getvalue()


def _stix_id(stix_type: str, seed: str) -> str:
    return f"{stix_type}--{uuid.uuid5(uuid.NAMESPACE_URL, f'logsieve:{stix_type}:{seed}')}"


def _export_stix(result: InvestigationResult) -> str:
    created = result.created_at.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    identity_id = _stix_id("identity", "gloseclab-logsieve")
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": created,
            "modified": created,
            "name": "GloSecLab LogSieve v1.0",
            "identity_class": "system",
        }
    ]

    for profile in result.attacker_profiles:
        ind_id = _stix_id("indicator", f"{result.investigation_id}:ip:{profile.src_ip}")
        ip_type = "ipv6-addr" if ":" in profile.src_ip else "ipv4-addr"
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": created,
                "modified": created,
                "created_by_ref": identity_id,
                "name": f"Threat Actor IP {profile.src_ip} (Risk {profile.risk_score}/100)",
                "description": (
                    f"Categories: {', '.join(profile.categories)}; "
                    f"MITRE: {', '.join(profile.mitre_techniques)}"
                ),
                "indicator_types": ["malicious-activity"],
                "pattern": f"[{ip_type}:value = '{profile.src_ip}']",
                "pattern_type": "stix",
                "valid_from": profile.first_seen.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "confidence": profile.risk_score,
            }
        )

        for tech in profile.mitre_techniques:
            ap_id = _stix_id("attack-pattern", tech)
            if not any(o["id"] == ap_id for o in objects):
                objects.append(
                    {
                        "type": "attack-pattern",
                        "spec_version": "2.1",
                        "id": ap_id,
                        "created": created,
                        "modified": created,
                        "name": f"MITRE ATT&CK {tech}",
                        "external_references": [
                            {"source_name": "mitre-attack", "external_id": tech}
                        ],
                    }
                )
            rel_id = _stix_id("relationship", f"{ind_id}:{ap_id}")
            objects.append(
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": rel_id,
                    "created": created,
                    "modified": created,
                    "relationship_type": "indicates",
                    "source_ref": ind_id,
                    "target_ref": ap_id,
                }
            )

    bundle = {
        "type": "bundle",
        "id": _stix_id("bundle", result.investigation_id),
        "objects": objects,
    }
    return json.dumps(bundle, indent=2)


def _escape_md(text: str) -> str:
    """Escape HTML tags, pipes, and backticks in dynamic log values for safe Markdown."""
    escaped = html.escape(text, quote=True)
    return escaped.replace("`", "'").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _export_markdown(result: InvestigationResult) -> str:
    targets_str = ", ".join(_escape_md(t) for t in result.targets) if result.targets else "N/A"
    lines: list[str] = [
        f"# LogSieve v1.0 Incident Report (`{_escape_md(result.investigation_id)}`)",
        "",
        f"- **Generated (UTC):** {result.created_at.isoformat()}",
        f"- **Targets:** {targets_str}",
        f"- **Total Events Parsed:** {result.total_events}",
        f"- **Total Threat Findings:** {result.total_findings}",
        f"- **Flagged Source IPs:** {len(result.attacker_profiles)}",
        "",
        "## Attacker Risk Summary",
        "",
    ]
    if not result.attacker_profiles:
        lines.append("_No source IPs met the minimum threat score threshold._")
    else:
        lines.extend(
            [
                "| Source IP | Risk Score | Severity | Findings | Categories | MITRE ATT&CK |",
                "|---|---:|---|---:|---|---|",
            ]
        )
        for p in result.attacker_profiles:
            lines.append(
                f"| `{_escape_md(p.src_ip)}` | {p.risk_score}/100 | {_escape_md(p.severity.upper())} | "
                f"{p.finding_count} | {_escape_md(', '.join(p.categories))} | "
                f"{_escape_md(', '.join(p.mitre_techniques))} |"
            )

        lines.extend(["", "## Reconstructed Attack Chains", ""])
        for p in result.attacker_profiles:
            lines.append(f"### `{_escape_md(p.src_ip)}` (Score: {p.risk_score}/100)")
            lines.append("")
            for stage in p.attack_chain:
                lines.append(
                    f"- `{stage.timestamp.isoformat()}` **{_escape_md(stage.stage)}** — {_escape_md(stage.description)}"
                )
            lines.append("")

    lines.extend(["## Extracted IOCs", ""])
    for ioc_type, values in result.iocs.items():
        if values:
            safe_vals = ", ".join(f"`{_escape_md(v)}`" for v in values[:30])
            lines.append(f"- **{_escape_md(ioc_type)}**: {safe_vals}")
    if not any(result.iocs.values()):
        lines.append("_No IOCs extracted._")

    return "\n".join(lines) + "\n"


def export_report(
    result: InvestigationResult,
    fmt: str,
    output_path: str | Path | None = None,
) -> str:
    """Render an InvestigationResult into json, csv, stix, or md format."""
    normalized = fmt.lower()
    if normalized not in EXPORT_FORMATS:
        raise ValueError(f"Unsupported export format: {fmt}")

    if normalized == "json":
        content = _export_json(result)
    elif normalized == "csv":
        content = _export_csv(result)
    elif normalized == "stix":
        content = _export_stix(result)
    else:
        content = _export_markdown(result)

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(content, encoding="utf-8")

    return content
