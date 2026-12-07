"""Unit tests for SQLite persistence and JSON/CSV/STIX 2.1/Markdown exporters."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest

from logsieve.hunters.correlator import run_investigation
from logsieve.io.report_exporter import export_report
from logsieve.models import LogEvent
from logsieve.storage.timeline_db import TimelineDB


class TestStorageAndExporters(unittest.TestCase):
    def _sample_result(self):
        ts = datetime(2026, 12, 7, 15, 0, 0, tzinfo=timezone.utc)
        events = [
            LogEvent(
                timestamp=ts,
                raw_timestamp=ts.isoformat(),
                src_ip="198.51.100.42",
                source_file="web.log",
                line_number=1,
                log_format="nginx",
                method="GET",
                path="/.git/config",
                status=404,
                user_agent="nikto/2.5",
                event_type="web_access",
            ),
            LogEvent(
                timestamp=ts,
                raw_timestamp=ts.isoformat(),
                src_ip="198.51.100.42",
                source_file="web.log",
                line_number=2,
                log_format="nginx",
                method="GET",
                path="/uploads/cmd.php",
                query="cmd=uname",
                status=200,
                user_agent="curl/8.0",
                event_type="web_access",
            ),
        ]
        return run_investigation(events, targets=["web.log"], min_score=20, investigation_id="inv-test-001")

    def test_sqlite_persistence_roundtrip(self) -> None:
        result = self._sample_result()
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "investigations.db"
            db = TimelineDB(db_path)
            saved_id = db.save_investigation(result)
            self.assertEqual(saved_id, "inv-test-001")

            listing = db.list_investigations()
            self.assertEqual(len(listing), 1)
            self.assertEqual(listing[0]["id"], "inv-test-001")

            loaded = db.get_investigation("inv-test-001")
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded["total_events"], 2)
            self.assertEqual(len(loaded["attacker_profiles"]), 1)
            self.assertEqual(loaded["attacker_profiles"][0]["src_ip"], "198.51.100.42")
            self.assertIn("198.51.100.42", loaded["iocs"]["ips"])

    def test_all_report_exporters(self) -> None:
        result = self._sample_result()
        with tempfile.TemporaryDirectory() as tmp:
            # JSON
            json_out = Path(tmp) / "report.json"
            json_str = export_report(result, "json", output_path=json_out)
            parsed_json = json.loads(json_str)
            self.assertEqual(parsed_json["investigation_id"], "inv-test-001")
            self.assertEqual(parsed_json["summary"]["attacker_count"], 1)
            self.assertTrue(json_out.exists())

            # CSV
            csv_str = export_report(result, "csv")
            rows = list(csv.reader(io.StringIO(csv_str)))
            self.assertEqual(rows[0][0], "timestamp")
            self.assertGreaterEqual(len(rows), 3)

            # STIX 2.1
            stix_str = export_report(result, "stix")
            bundle = json.loads(stix_str)
            self.assertEqual(bundle["type"], "bundle")
            obj_types = {obj["type"] for obj in bundle["objects"]}
            self.assertIn("identity", obj_types)
            self.assertIn("indicator", obj_types)
            self.assertIn("attack-pattern", obj_types)
            self.assertIn("relationship", obj_types)

            # Markdown
            md_str = export_report(result, "md")
            self.assertIn("# LogSieve v1.0 Incident Report", md_str)
            self.assertIn("198.51.100.42", md_str)
            self.assertIn("Reconstructed Attack Chains", md_str)
