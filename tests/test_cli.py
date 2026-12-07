"""Unit tests for CLI flags, ASCII fallback, and web dashboard."""

from __future__ import annotations

from contextlib import redirect_stdout
import gzip
import io
import json
from pathlib import Path
import tempfile
import unittest
from urllib.request import urlopen

from logsieve.cli import build_parser, render_banner, run_cli
from logsieve.hunters.correlator import run_investigation
from logsieve.storage.timeline_db import TimelineDB
from logsieve.web.dashboard import launch_dashboard


class TestCLIAndDashboard(unittest.TestCase):
    def test_cli_flags_and_ascii_banner(self) -> None:
        parser = build_parser()
        args = parser.parse_args(
            [
                "-f",
                "sample.log",
                "--format",
                "nginx",
                "--hunt",
                "sqli",
                "--min-score",
                "50",
                "--ip",
                "198.51.100.1",
                "--web",
                "--web-port",
                "9988",
                "--no-browser",
                "--export",
                "json",
                "--no-color",
            ]
        )
        self.assertEqual(args.file, "sample.log")
        self.assertEqual(args.log_format, "nginx")
        self.assertEqual(args.hunt, "sqli")
        self.assertEqual(args.min_score, 50)
        self.assertEqual(args.ip, "198.51.100.1")
        self.assertTrue(args.web)
        self.assertEqual(args.web_port, 9988)
        self.assertTrue(args.no_browser)
        self.assertEqual(args.export, "json")
        self.assertTrue(args.no_color)

        ascii_banner = render_banner(no_color=True)
        self.assertIn("LOGSIEVE", ascii_banner)
        self.assertNotIn("\033[", ascii_banner)

    def test_cli_end_to_end_with_gz_filter_and_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            log_gz = tmp_path / "nginx.log.gz"
            db_path = tmp_path / "db.sqlite"
            export_path = tmp_path / "out.json"

            with gzip.open(log_gz, "wt", encoding="utf-8") as fh:
                fh.write(
                    '198.51.100.10 - - [07/Dec/2026:10:00:00 +0000] '
                    '"GET /items?id=1%27%20UNION%20SELECT%201%2C2-- HTTP/1.1" 500 512 "-" "sqlmap/1.8"\n'
                )
                fh.write(
                    '198.51.100.20 - - [07/Dec/2026:10:00:05 +0000] '
                    '"GET /../../etc/passwd HTTP/1.1" 404 128 "-" "curl/8.0"\n'
                )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = run_cli(
                    [
                        "-f",
                        str(log_gz),
                        "--hunt",
                        "sqli",
                        "--min-score",
                        "30",
                        "--ip",
                        "198.51.100.10",
                        "--db",
                        str(db_path),
                        "--export",
                        "json",
                        "-o",
                        str(export_path),
                        "--no-color",
                    ]
                )

            self.assertEqual(rc, 0)
            self.assertTrue(export_path.exists())
            exported = json.loads(export_path.read_text(encoding="utf-8"))
            self.assertEqual(exported["summary"]["attacker_count"], 1)
            self.assertEqual(exported["attacker_profiles"][0]["src_ip"], "198.51.100.10")

            db = TimelineDB(db_path)
            self.assertEqual(len(db.list_investigations()), 1)

    def test_web_dashboard_serves_html_and_api(self) -> None:
        result = run_investigation([], targets=["empty.log"])
        server = launch_dashboard(result, host="127.0.0.1", port=0, open_browser=False, block=False)
        try:
            port = server.server_address[1]
            with urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = resp.read().decode("utf-8")
                self.assertIn("DARK SOC CONSOLE", body)

            with urlopen(f"http://127.0.0.1:{port}/api/investigation", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["investigation_id"], result.investigation_id)
        finally:
            server.shutdown()
            server.server_close()
