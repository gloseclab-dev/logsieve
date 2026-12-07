"""SQLite persistence layer for LogSieve investigations, timelines, and IOCs."""

from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
from typing import Any

from logsieve.models import InvestigationResult

DEFAULT_DB_PATH = Path.home() / ".logsieve" / "investigations.db"


class TimelineDB:
    """SQLite storage manager for investigations, attacker profiles, timelines, and IOCs."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn:
            with conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS investigations (
                        id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        targets_json TEXT NOT NULL,
                        total_events INTEGER NOT NULL,
                        total_findings INTEGER NOT NULL,
                        format_counts_json TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS attacker_profiles (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        investigation_id TEXT NOT NULL,
                        src_ip TEXT NOT NULL,
                        risk_score INTEGER NOT NULL,
                        severity TEXT NOT NULL,
                        first_seen TEXT NOT NULL,
                        last_seen TEXT NOT NULL,
                        event_count INTEGER NOT NULL,
                        finding_count INTEGER NOT NULL,
                        categories_json TEXT NOT NULL,
                        mitre_json TEXT NOT NULL,
                        chain_json TEXT NOT NULL,
                        iocs_json TEXT NOT NULL,
                        FOREIGN KEY (investigation_id) REFERENCES investigations(id)
                    );

                    CREATE TABLE IF NOT EXISTS timeline_findings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        investigation_id TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        src_ip TEXT NOT NULL,
                        rule_id TEXT NOT NULL,
                        title TEXT NOT NULL,
                        category TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        score_weight INTEGER NOT NULL,
                        mitre_id TEXT NOT NULL,
                        mitre_tactic TEXT NOT NULL,
                        source_file TEXT NOT NULL,
                        line_number INTEGER NOT NULL,
                        indicator TEXT NOT NULL,
                        description TEXT NOT NULL,
                        FOREIGN KEY (investigation_id) REFERENCES investigations(id)
                    );

                    CREATE TABLE IF NOT EXISTS iocs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        investigation_id TEXT NOT NULL,
                        ioc_type TEXT NOT NULL,
                        ioc_value TEXT NOT NULL,
                        FOREIGN KEY (investigation_id) REFERENCES investigations(id)
                    );
                    """
                )

    def save_investigation(self, result: InvestigationResult) -> str:
        """Persist an InvestigationResult into SQLite and return its investigation_id."""
        with closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO investigations
                    (id, created_at, targets_json, total_events, total_findings, format_counts_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        result.investigation_id,
                        result.created_at.isoformat(),
                        json.dumps(result.targets),
                        result.total_events,
                        result.total_findings,
                        json.dumps(result.format_counts),
                    ),
                )

                # Clear prior child rows if re-saving the same investigation_id
                for table in ("attacker_profiles", "timeline_findings", "iocs"):
                    conn.execute(
                        f"DELETE FROM {table} WHERE investigation_id = ?",
                        (result.investigation_id,),
                    )

                for profile in result.attacker_profiles:
                    chain_payload = [
                        {
                            "stage": s.stage,
                            "timestamp": s.timestamp.isoformat(),
                            "description": s.description,
                            "category": s.category,
                            "status": s.status,
                            "rule_id": s.rule_id,
                        }
                        for s in profile.attack_chain
                    ]
                    conn.execute(
                        """
                        INSERT INTO attacker_profiles
                        (investigation_id, src_ip, risk_score, severity, first_seen, last_seen,
                         event_count, finding_count, categories_json, mitre_json, chain_json, iocs_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            result.investigation_id,
                            profile.src_ip,
                            profile.risk_score,
                            profile.severity,
                            profile.first_seen.isoformat(),
                            profile.last_seen.isoformat(),
                            profile.event_count,
                            profile.finding_count,
                            json.dumps(profile.categories),
                            json.dumps(profile.mitre_techniques),
                            json.dumps(chain_payload),
                            json.dumps(profile.iocs),
                        ),
                    )

                for f in result.findings:
                    conn.execute(
                        """
                        INSERT INTO timeline_findings
                        (investigation_id, timestamp, src_ip, rule_id, title, category, severity,
                         score_weight, mitre_id, mitre_tactic, source_file, line_number, indicator, description)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            result.investigation_id,
                            f.timestamp.isoformat(),
                            f.src_ip,
                            f.rule_id,
                            f.title,
                            f.category,
                            f.severity,
                            f.score_weight,
                            f.mitre_id,
                            f.mitre_tactic,
                            f.source_file,
                            f.line_number,
                            f.indicator,
                            f.description,
                        ),
                    )

                for ioc_type, values in result.iocs.items():
                    for val in values:
                        conn.execute(
                            """
                            INSERT INTO iocs (investigation_id, ioc_type, ioc_value)
                            VALUES (?, ?, ?)
                            """,
                            (result.investigation_id, ioc_type, val),
                        )

        return result.investigation_id

    def list_investigations(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return recent investigation metadata summaries."""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, created_at, targets_json, total_events, total_findings, format_counts_json
                FROM investigations
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [
                {
                    "id": row["id"],
                    "created_at": row["created_at"],
                    "targets": json.loads(row["targets_json"]),
                    "total_events": row["total_events"],
                    "total_findings": row["total_findings"],
                    "format_counts": json.loads(row["format_counts_json"]),
                }
                for row in rows
            ]

    def get_investigation(self, investigation_id: str) -> dict[str, Any] | None:
        """Load a persisted investigation with attacker profiles, timeline findings, and IOCs."""
        with closing(self._connect()) as conn:
            inv = conn.execute(
                "SELECT * FROM investigations WHERE id = ?",
                (investigation_id,),
            ).fetchone()
            if inv is None:
                return None

            profiles = conn.execute(
                """
                SELECT * FROM attacker_profiles
                WHERE investigation_id = ?
                ORDER BY risk_score DESC
                """,
                (investigation_id,),
            ).fetchall()

            findings = conn.execute(
                """
                SELECT * FROM timeline_findings
                WHERE investigation_id = ?
                ORDER BY timestamp ASC
                """,
                (investigation_id,),
            ).fetchall()

            ioc_rows = conn.execute(
                "SELECT ioc_type, ioc_value FROM iocs WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchall()

            iocs: dict[str, list[str]] = {}
            for row in ioc_rows:
                iocs.setdefault(row["ioc_type"], []).append(row["ioc_value"])

            return {
                "id": inv["id"],
                "created_at": inv["created_at"],
                "targets": json.loads(inv["targets_json"]),
                "total_events": inv["total_events"],
                "total_findings": inv["total_findings"],
                "format_counts": json.loads(inv["format_counts_json"]),
                "attacker_profiles": [
                    {
                        "src_ip": p["src_ip"],
                        "risk_score": p["risk_score"],
                        "severity": p["severity"],
                        "first_seen": p["first_seen"],
                        "last_seen": p["last_seen"],
                        "event_count": p["event_count"],
                        "finding_count": p["finding_count"],
                        "categories": json.loads(p["categories_json"]),
                        "mitre_techniques": json.loads(p["mitre_json"]),
                        "attack_chain": json.loads(p["chain_json"]),
                        "iocs": json.loads(p["iocs_json"]),
                    }
                    for p in profiles
                ],
                "timeline_findings": [dict(f) for f in findings],
                "iocs": iocs,
            }
