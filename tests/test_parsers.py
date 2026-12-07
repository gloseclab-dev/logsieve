"""Unit tests for streaming log parsers and format auto-detection."""

from __future__ import annotations

import gzip
from pathlib import Path
import tempfile
import unittest

from logsieve.parsers import detect_format, stream_directory, stream_file


class TestParsersAndStreaming(unittest.TestCase):
    def test_detect_formats(self) -> None:
        nginx_lines = [
            '192.0.2.10 - - [07/Dec/2026:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"'
        ]
        apache_clf_lines = [
            '192.0.2.11 - frank [07/Dec/2026:10:00:01 +0000] "GET /apache_pb.gif HTTP/1.0" 200 2326'
        ]
        auth_lines = [
            "Dec  7 10:01:02 prod sshd[1234]: Failed password for invalid user admin from 198.51.100.5 port 51234 ssh2"
        ]
        json_lines = [
            '{"timestamp": "2026-12-07T10:02:00Z", "src_ip": "203.0.113.8", "method": "GET", "path": "/api", "status": 200}'
        ]

        self.assertEqual(detect_format(nginx_lines), "nginx")
        self.assertEqual(detect_format(apache_clf_lines), "apache")
        self.assertEqual(detect_format(auth_lines), "auth")
        self.assertEqual(detect_format(json_lines), "jsonl")

    def test_gzip_streaming_web_access(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gz_path = Path(tmp) / "access.log.gz"
            lines = [
                '198.51.100.20 - - [07/Dec/2026:12:00:00 +0000] "GET /search?q=logs HTTP/1.1" 200 1024 "https://example.com" "Mozilla/5.0"\n',
                '198.51.100.21 - - [07/Dec/2026:12:00:05 +0000] "POST /login HTTP/1.1" 401 128 "-" "curl/8.0"\n',
            ]
            with gzip.open(gz_path, "wt", encoding="utf-8") as fh:
                fh.writelines(lines)

            events = list(stream_file(gz_path, log_format="auto"))
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0].src_ip, "198.51.100.20")
            self.assertEqual(events[0].path, "/search")
            self.assertEqual(events[0].query, "q=logs")
            self.assertEqual(events[0].status, 200)
            self.assertEqual(events[1].method, "POST")
            self.assertEqual(events[1].user_agent, "curl/8.0")

    def test_linux_auth_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            auth_path = Path(tmp) / "auth.log"
            auth_path.write_text(
                "\n".join(
                    [
                        "Dec  7 11:00:01 host sshd[101]: Failed password for root from 198.51.100.77 port 44110 ssh2",
                        "Dec  7 11:00:05 host sshd[102]: Invalid user deploy from 198.51.100.77 port 44112",
                        "Dec  7 11:00:10 host sshd[103]: Accepted publickey for ops from 192.0.2.50 port 50001 ssh2",
                        "Dec  7 11:01:00 host sudo: ops : TTY=pts/0 ; PWD=/home/ops ; USER=root ; COMMAND=/bin/bash",
                    ]
                ),
                encoding="utf-8",
            )
            events = list(stream_file(auth_path, log_format="auto"))
            self.assertEqual(len(events), 4)
            self.assertEqual(events[0].event_type, "ssh_failed")
            self.assertEqual(events[0].username, "root")
            self.assertEqual(events[1].event_type, "ssh_invalid_user")
            self.assertEqual(events[2].event_type, "ssh_accepted")
            self.assertEqual(events[3].event_type, "sudo")
            self.assertEqual(events[3].command, "/bin/bash")

    def test_json_malformed_line_tolerance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jsonl_path = Path(tmp) / "events.jsonl"
            jsonl_path.write_text(
                "\n".join(
                    [
                        '{"timestamp": "2026-12-07T10:00:00Z", "src_ip": "203.0.113.10", "path": "/ok", "status": 200}',
                        "{broken json line",
                        "not json at all",
                        '{"timestamp": "2026-12-07T10:00:05Z", "src_ip": "203.0.113.11", "path": "/.env", "status": 404}',
                    ]
                ),
                encoding="utf-8",
            )
            events = list(stream_file(jsonl_path, log_format="auto"))
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0].path, "/ok")
            self.assertEqual(events[1].path, "/.env")

    def test_recursive_directory_streaming(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub = root / "nested"
            sub.mkdir()
            (root / "web.log").write_text(
                '192.0.2.1 - - [07/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 10 "-" "UA"\n',
                encoding="utf-8",
            )
            (sub / "sub.jsonl").write_text(
                '{"timestamp": "2026-12-07T10:00:02Z", "src_ip": "192.0.2.2", "path": "/b", "status": 200}\n',
                encoding="utf-8",
            )
            events = list(stream_directory(root))
            self.assertEqual(len(events), 2)
            self.assertEqual({e.src_ip for e in events}, {"192.0.2.1", "192.0.2.2"})
