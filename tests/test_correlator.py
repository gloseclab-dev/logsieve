"""Unit tests for multi-stage attack correlation and risk scoring."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest

from logsieve.hunters.correlator import run_investigation
from logsieve.models import LogEvent


class TestCorrelator(unittest.TestCase):
    def test_multistage_attack_chain_and_scoring(self) -> None:
        base = datetime(2026, 12, 7, 14, 0, 0, tzinfo=timezone.utc)
        events = [
            # Benign IP (should be excluded at min_score=30)
            LogEvent(
                timestamp=base,
                raw_timestamp=base.isoformat(),
                src_ip="192.0.2.5",
                source_file="access.log",
                line_number=1,
                log_format="nginx",
                method="GET",
                path="/index.html",
                status=200,
                user_agent="Mozilla/5.0",
                event_type="web_access",
            ),
            # Attacker Stage 1: Recon
            LogEvent(
                timestamp=base + timedelta(seconds=5),
                raw_timestamp="",
                src_ip="203.0.113.66",
                source_file="access.log",
                line_number=2,
                log_format="nginx",
                method="GET",
                path="/.env",
                status=404,
                user_agent="ffuf/v2.0",
                event_type="web_access",
            ),
            # Attacker Stage 2: SQLi Exploit Attempt
            LogEvent(
                timestamp=base + timedelta(seconds=15),
                raw_timestamp="",
                src_ip="203.0.113.66",
                source_file="access.log",
                line_number=3,
                log_format="nginx",
                method="GET",
                path="/login",
                query="user=admin%27%20UNION%20SELECT%201%2C2--",
                status=500,
                user_agent="sqlmap/1.8",
                event_type="web_access",
            ),
            # Attacker Stage 3: WebShell Post-Exploit 200 OK
            LogEvent(
                timestamp=base + timedelta(seconds=30),
                raw_timestamp="",
                src_ip="203.0.113.66",
                source_file="access.log",
                line_number=4,
                log_format="nginx",
                method="GET",
                path="/uploads/shell.php",
                query="cmd=id",
                status=200,
                user_agent="curl/8.1",
                event_type="web_access",
            ),
        ]

        result = run_investigation(events, targets=["access.log"], min_score=30)
        self.assertEqual(result.total_events, 4)
        self.assertEqual(len(result.attacker_profiles), 1)

        profile = result.attacker_profiles[0]
        self.assertEqual(profile.src_ip, "203.0.113.66")
        self.assertGreaterEqual(profile.risk_score, 85)
        self.assertLessEqual(profile.risk_score, 100)
        self.assertEqual(profile.severity, "critical")

        stages = [s.stage for s in profile.attack_chain]
        self.assertIn("Reconnaissance", stages)
        self.assertIn("Exploit Attempt", stages)
        self.assertTrue(any("Post-Exploit" in s for s in stages))
        self.assertIn("T1595", profile.mitre_techniques)
        self.assertIn("T1190", profile.mitre_techniques)
        self.assertIn("T1505.003", profile.mitre_techniques)
