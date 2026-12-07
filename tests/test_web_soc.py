"""Security, SSE, hunt workflow, history, and export tests for Dark SOC Workbench."""

from __future__ import annotations

from datetime import datetime, timezone
import gzip
import http.client
import io
import json
from pathlib import Path
import re
import tempfile
import unittest

from logsieve.hunters.correlator import run_investigation
from logsieve.models import LogEvent
from logsieve.web.server import launch_workbench


class TestWebSocWorkbench(unittest.TestCase):
    def _request(
        self,
        port: int,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, data
        finally:
            conn.close()

    def test_host_header_rebinding_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wb.db"
            server = launch_workbench(
                run_investigation([], targets=[]),
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                open_browser=False,
                block=False,
            )
            try:
                port = server.server_address[1]
                for bad_host in ("evil.com", "localhost.evil.com", "192.168.1.50:8877", "127.0.0.1@evil.com"):
                    status, _, data = self._request(
                        port,
                        "GET",
                        "/api/investigation",
                        headers={"Host": bad_host},
                    )
                    self.assertEqual(status, 403, msg=f"Expected 403 for Host={bad_host}")
                    self.assertIn("Host header", data.decode("utf-8"))

                status_ok, _, _ = self._request(
                    port,
                    "GET",
                    "/api/investigation",
                    headers={"Host": f"localhost:{port}"},
                )
                self.assertEqual(status_ok, 200)
            finally:
                server.shutdown()
                server.server_close()

    def _build_multipart(
        self,
        fields: dict[str, str],
        files: list[tuple[str, str, bytes]],
    ) -> tuple[str, bytes]:
        boundary = "----LogSieveTestBoundary7d9f2a"
        buf = io.BytesIO()
        for key, val in fields.items():
            buf.write(f"--{boundary}\r\n".encode("ascii"))
            buf.write(f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode("utf-8"))
            buf.write(val.encode("utf-8"))
            buf.write(b"\r\n")
        for field_name, filename, content in files:
            buf.write(f"--{boundary}\r\n".encode("ascii"))
            buf.write(
                f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
                f"Content-Type: application/octet-stream\r\n\r\n".encode("utf-8")
            )
            buf.write(content)
            buf.write(b"\r\n")
        buf.write(f"--{boundary}--\r\n".encode("ascii"))
        return f"multipart/form-data; boundary={boundary}", buf.getvalue()

    def test_dropzone_ui_and_multipart_gz_upload_with_xss_filename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wb.db"
            server = launch_workbench(
                run_investigation([], targets=[]),
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                open_browser=False,
                block=False,
            )
            try:
                port = server.server_address[1]
                token = server.session_token

                # Verify Dropzone + hidden file input + collapsed server path toggle in UI
                st_ui, _, ui_bytes = self._request(port, "GET", "/")
                self.assertEqual(st_ui, 200)
                ui_html = ui_bytes.decode("utf-8")
                self.assertIn('id="log-dropzone"', ui_html)
                self.assertIn('id="log-file-input"', ui_html)
                self.assertIn('id="toggle-server-path-btn"', ui_html)
                self.assertIn('id="server-path-wrap" class="server-path-wrap" style="display:none"', ui_html)

                # Build compressed .gz log and plain .log with XSS-crafted filename
                gz_buf = io.BytesIO()
                with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gz:
                    gz.write(
                        b'203.0.113.77 - - [07/Dec/2026:19:00:00 +0000] "GET /.env HTTP/1.1" 404 128 "-" "ffuf/v2.0"\n'
                    )
                plain_bytes = (
                    b'203.0.113.77 - - [07/Dec/2026:19:00:10 +0000] '
                    b'"GET /items?id=1%27%20UNION%20SELECT%201%2C2-- HTTP/1.1" 500 256 "-" "sqlmap/1.8"\n'
                )

                content_type, body = self._build_multipart(
                    fields={"log_format": "auto", "hunt_category": "all", "min_score": "30"},
                    files=[
                        ("files", "access.log.gz", gz_buf.getvalue()),
                        ("files", "../../<img src=x onerror=alert(1)>.log", plain_bytes),
                    ],
                )

                # Missing token rejected on multipart upload
                st_no_tok, _, _ = self._request(
                    port,
                    "POST",
                    "/api/hunt",
                    headers={"Content-Type": content_type, "Content-Length": str(len(body))},
                    body=body,
                )
                self.assertEqual(st_no_tok, 403)

                # Valid token processes both .gz and plain uploaded logs
                st_ok, _, resp_bytes = self._request(
                    port,
                    "POST",
                    "/api/hunt",
                    headers={
                        "Content-Type": content_type,
                        "Content-Length": str(len(body)),
                        "X-LogSieve-Token": token,
                    },
                    body=body,
                )
                self.assertEqual(st_ok, 202)
                resp_json = json.loads(resp_bytes)
                self.assertEqual(resp_json["status"], "started")
                self.assertEqual(
                    resp_json["targets"],
                    ["access.log.gz", "<img src=x onerror=alert(1)>.log"],
                )
                self.assertTrue(server.job_manager.wait_idle(timeout=5.0))

                # Verify both logs were parsed and correlated
                st_inv, _, inv_bytes = self._request(port, "GET", "/api/investigation")
                self.assertEqual(st_inv, 200)
                inv = json.loads(inv_bytes)
                self.assertEqual(inv["summary"]["total_events"], 2)
                self.assertEqual(inv["attacker_profiles"][0]["src_ip"], "203.0.113.77")

                # Verify XSS-crafted filename is escaped in HTML and Markdown exports
                _, _, html_after = self._request(port, "GET", "/")
                self.assertNotIn("<img src=x onerror=alert(1)>", html_after.decode("utf-8"))

                st_md, _, md_bytes = self._request(
                    port,
                    "POST",
                    "/api/export",
                    headers={"Content-Type": "application/json", "X-LogSieve-Token": token},
                    body=json.dumps({"format": "md"}).encode("utf-8"),
                )
                self.assertEqual(st_md, 200)
                md_text = md_bytes.decode("utf-8")
                self.assertNotIn("<img src=x onerror=alert(1)>", md_text)
                self.assertIn("&lt;img src=x onerror=alert(1)&gt;.log", md_text)
            finally:
                server.shutdown()
                server.server_close()

    def test_upload_size_limit_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wb.db"
            server = launch_workbench(
                run_investigation([], targets=[]),
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                open_browser=False,
                block=False,
                max_upload_bytes=128,
            )
            try:
                port = server.server_address[1]
                ct, body = self._build_multipart(
                    fields={"log_format": "auto"},
                    files=[("files", "big.log", b"A" * 512)],
                )
                st, _, err_bytes = self._request(
                    port,
                    "POST",
                    "/api/hunt",
                    headers={
                        "Content-Type": ct,
                        "Content-Length": str(len(body)),
                        "X-LogSieve-Token": server.session_token,
                    },
                    body=body,
                )
                self.assertEqual(st, 413)
                self.assertIn("max upload limit", err_bytes.decode("utf-8"))
            finally:
                server.shutdown()
                server.server_close()

    def test_session_token_enforcement_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wb.db"
            server = launch_workbench(
                run_investigation([], targets=[]),
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                open_browser=False,
                block=False,
            )
            try:
                port = server.server_address[1]
                status, headers, html_bytes = self._request(port, "GET", "/")
                self.assertEqual(status, 200)
                self.assertIn("content-security-policy", headers)
                html_text = html_bytes.decode("utf-8")
                self.assertNotIn("https://", html_text)
                self.assertNotIn("http://", html_text)

                match = re.search(r'<meta name="logsieve-token" content="([^"]+)"', html_text)
                self.assertIsNotNone(match)
                assert match is not None
                token = match.group(1)
                self.assertEqual(token, server.session_token)

                for route in ("/api/hunt", "/api/hunt/stop", "/api/export"):
                    st_missing, _, _ = self._request(
                        port,
                        "POST",
                        route,
                        headers={"Content-Type": "application/json"},
                        body=b"{}",
                    )
                    self.assertEqual(st_missing, 403, msg=f"Missing token must fail on {route}")

                    st_bad, _, _ = self._request(
                        port,
                        "POST",
                        route,
                        headers={
                            "Content-Type": "application/json",
                            "X-LogSieve-Token": "wrong-token",
                        },
                        body=b"{}",
                    )
                    self.assertEqual(st_bad, 403, msg=f"Bad token must fail on {route}")
            finally:
                server.shutdown()
                server.server_close()

    def _build_multipart(
        self,
        fields: dict[str, str],
        files: list[tuple[str, str, bytes]],
    ) -> tuple[str, bytes]:
        boundary = "----LogSieveTestBoundary7d9f2a"
        buf = io.BytesIO()
        for key, val in fields.items():
            buf.write(f"--{boundary}\r\n".encode("ascii"))
            buf.write(f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode("utf-8"))
            buf.write(val.encode("utf-8"))
            buf.write(b"\r\n")
        for field_name, filename, content in files:
            buf.write(f"--{boundary}\r\n".encode("ascii"))
            buf.write(
                f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
                f"Content-Type: application/octet-stream\r\n\r\n".encode("utf-8")
            )
            buf.write(content)
            buf.write(b"\r\n")
        buf.write(f"--{boundary}--\r\n".encode("ascii"))
        return f"multipart/form-data; boundary={boundary}", buf.getvalue()

    def test_dropzone_ui_and_multipart_gz_upload_with_xss_filename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wb.db"
            server = launch_workbench(
                run_investigation([], targets=[]),
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                open_browser=False,
                block=False,
            )
            try:
                port = server.server_address[1]
                token = server.session_token

                # Verify Dropzone + hidden file input + collapsed server path toggle in UI
                st_ui, _, ui_bytes = self._request(port, "GET", "/")
                self.assertEqual(st_ui, 200)
                ui_html = ui_bytes.decode("utf-8")
                self.assertIn('id="log-dropzone"', ui_html)
                self.assertIn('id="log-file-input"', ui_html)
                self.assertIn('id="toggle-server-path-btn"', ui_html)
                self.assertIn('id="server-path-wrap" class="server-path-wrap" style="display:none"', ui_html)

                # Build compressed .gz log and plain .log with XSS-crafted filename
                gz_buf = io.BytesIO()
                with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gz:
                    gz.write(
                        b'203.0.113.77 - - [07/Dec/2026:19:00:00 +0000] "GET /.env HTTP/1.1" 404 128 "-" "ffuf/v2.0"\n'
                    )
                plain_bytes = (
                    b'203.0.113.77 - - [07/Dec/2026:19:00:10 +0000] '
                    b'"GET /items?id=1%27%20UNION%20SELECT%201%2C2-- HTTP/1.1" 500 256 "-" "sqlmap/1.8"\n'
                )

                content_type, body = self._build_multipart(
                    fields={"log_format": "auto", "hunt_category": "all", "min_score": "30"},
                    files=[
                        ("files", "access.log.gz", gz_buf.getvalue()),
                        ("files", "../../<img src=x onerror=alert(1)>.log", plain_bytes),
                    ],
                )

                # Missing token rejected on multipart upload
                st_no_tok, _, _ = self._request(
                    port,
                    "POST",
                    "/api/hunt",
                    headers={"Content-Type": content_type, "Content-Length": str(len(body))},
                    body=body,
                )
                self.assertEqual(st_no_tok, 403)

                # Valid token processes both .gz and plain uploaded logs
                st_ok, _, resp_bytes = self._request(
                    port,
                    "POST",
                    "/api/hunt",
                    headers={
                        "Content-Type": content_type,
                        "Content-Length": str(len(body)),
                        "X-LogSieve-Token": token,
                    },
                    body=body,
                )
                self.assertEqual(st_ok, 202)
                resp_json = json.loads(resp_bytes)
                self.assertEqual(resp_json["status"], "started")
                self.assertEqual(
                    resp_json["targets"],
                    ["access.log.gz", "<img src=x onerror=alert(1)>.log"],
                )
                self.assertTrue(server.job_manager.wait_idle(timeout=5.0))

                # Verify both logs were parsed and correlated
                st_inv, _, inv_bytes = self._request(port, "GET", "/api/investigation")
                self.assertEqual(st_inv, 200)
                inv = json.loads(inv_bytes)
                self.assertEqual(inv["summary"]["total_events"], 2)
                self.assertEqual(inv["attacker_profiles"][0]["src_ip"], "203.0.113.77")

                # Verify XSS-crafted filename is escaped in HTML and Markdown exports
                _, _, html_after = self._request(port, "GET", "/")
                self.assertNotIn("<img src=x onerror=alert(1)>", html_after.decode("utf-8"))

                st_md, _, md_bytes = self._request(
                    port,
                    "POST",
                    "/api/export",
                    headers={"Content-Type": "application/json", "X-LogSieve-Token": token},
                    body=json.dumps({"format": "md"}).encode("utf-8"),
                )
                self.assertEqual(st_md, 200)
                md_text = md_bytes.decode("utf-8")
                self.assertNotIn("<img src=x onerror=alert(1)>", md_text)
                self.assertIn("&lt;img src=x onerror=alert(1)&gt;.log", md_text)
            finally:
                server.shutdown()
                server.server_close()

    def test_upload_size_limit_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wb.db"
            server = launch_workbench(
                run_investigation([], targets=[]),
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                open_browser=False,
                block=False,
                max_upload_bytes=128,
            )
            try:
                port = server.server_address[1]
                ct, body = self._build_multipart(
                    fields={"log_format": "auto"},
                    files=[("files", "big.log", b"A" * 512)],
                )
                st, _, err_bytes = self._request(
                    port,
                    "POST",
                    "/api/hunt",
                    headers={
                        "Content-Type": ct,
                        "Content-Length": str(len(body)),
                        "X-LogSieve-Token": server.session_token,
                    },
                    body=body,
                )
                self.assertEqual(st, 413)
                self.assertIn("max upload limit", err_bytes.decode("utf-8"))
            finally:
                server.shutdown()
                server.server_close()

    def test_xss_escaping_in_html_and_markdown_export(self) -> None:
        ts = datetime(2026, 12, 7, 16, 0, 0, tzinfo=timezone.utc)
        xss_ev = LogEvent(
            timestamp=ts,
            raw_timestamp=ts.isoformat(),
            src_ip="198.51.100.88",
            source_file="xss.log",
            line_number=1,
            log_format="nginx",
            method="GET",
            path="/search",
            query="q=<script>alert(1)</script>",
            status=200,
            user_agent="<img src=x onerror=alert(1)>",
            event_type="web_access",
        )
        result = run_investigation([xss_ev], targets=["xss.log"], min_score=10)

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wb.db"
            server = launch_workbench(
                result,
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                open_browser=False,
                block=False,
            )
            try:
                port = server.server_address[1]
                status, _, html_bytes = self._request(port, "GET", "/")
                self.assertEqual(status, 200)
                html_text = html_bytes.decode("utf-8")
                self.assertNotIn("<script>alert(1)</script>", html_text)
                self.assertNotIn("<img src=x onerror=alert(1)>", html_text)
                self.assertNotIn(".innerHTML", html_text)

                st_md, _, md_bytes = self._request(
                    port,
                    "POST",
                    "/api/export",
                    headers={
                        "Content-Type": "application/json",
                        "X-LogSieve-Token": server.session_token,
                    },
                    body=json.dumps({"format": "md"}).encode("utf-8"),
                )
                self.assertEqual(st_md, 200)
                md_text = md_bytes.decode("utf-8")
                self.assertNotIn("<script>alert(1)</script>", md_text)
                self.assertIn("&lt;script&gt;", md_text)
            finally:
                server.shutdown()
                server.server_close()

    def _build_multipart(
        self,
        fields: dict[str, str],
        files: list[tuple[str, str, bytes]],
    ) -> tuple[str, bytes]:
        boundary = "----LogSieveTestBoundary7d9f2a"
        buf = io.BytesIO()
        for key, val in fields.items():
            buf.write(f"--{boundary}\r\n".encode("ascii"))
            buf.write(f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode("utf-8"))
            buf.write(val.encode("utf-8"))
            buf.write(b"\r\n")
        for field_name, filename, content in files:
            buf.write(f"--{boundary}\r\n".encode("ascii"))
            buf.write(
                f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
                f"Content-Type: application/octet-stream\r\n\r\n".encode("utf-8")
            )
            buf.write(content)
            buf.write(b"\r\n")
        buf.write(f"--{boundary}--\r\n".encode("ascii"))
        return f"multipart/form-data; boundary={boundary}", buf.getvalue()

    def test_dropzone_ui_and_multipart_gz_upload_with_xss_filename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wb.db"
            server = launch_workbench(
                run_investigation([], targets=[]),
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                open_browser=False,
                block=False,
            )
            try:
                port = server.server_address[1]
                token = server.session_token

                # Verify Dropzone + hidden file input + collapsed server path toggle in UI
                st_ui, _, ui_bytes = self._request(port, "GET", "/")
                self.assertEqual(st_ui, 200)
                ui_html = ui_bytes.decode("utf-8")
                self.assertIn('id="log-dropzone"', ui_html)
                self.assertIn('id="log-file-input"', ui_html)
                self.assertIn('id="toggle-server-path-btn"', ui_html)
                self.assertIn('id="server-path-wrap" class="server-path-wrap" style="display:none"', ui_html)

                # Build compressed .gz log and plain .log with XSS-crafted filename
                gz_buf = io.BytesIO()
                with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gz:
                    gz.write(
                        b'203.0.113.77 - - [07/Dec/2026:19:00:00 +0000] "GET /.env HTTP/1.1" 404 128 "-" "ffuf/v2.0"\n'
                    )
                plain_bytes = (
                    b'203.0.113.77 - - [07/Dec/2026:19:00:10 +0000] '
                    b'"GET /items?id=1%27%20UNION%20SELECT%201%2C2-- HTTP/1.1" 500 256 "-" "sqlmap/1.8"\n'
                )

                content_type, body = self._build_multipart(
                    fields={"log_format": "auto", "hunt_category": "all", "min_score": "30"},
                    files=[
                        ("files", "access.log.gz", gz_buf.getvalue()),
                        ("files", "../../<img src=x onerror=alert(1)>.log", plain_bytes),
                    ],
                )

                # Missing token rejected on multipart upload
                st_no_tok, _, _ = self._request(
                    port,
                    "POST",
                    "/api/hunt",
                    headers={"Content-Type": content_type, "Content-Length": str(len(body))},
                    body=body,
                )
                self.assertEqual(st_no_tok, 403)

                # Valid token processes both .gz and plain uploaded logs
                st_ok, _, resp_bytes = self._request(
                    port,
                    "POST",
                    "/api/hunt",
                    headers={
                        "Content-Type": content_type,
                        "Content-Length": str(len(body)),
                        "X-LogSieve-Token": token,
                    },
                    body=body,
                )
                self.assertEqual(st_ok, 202)
                resp_json = json.loads(resp_bytes)
                self.assertEqual(resp_json["status"], "started")
                self.assertEqual(
                    resp_json["targets"],
                    ["access.log.gz", "<img src=x onerror=alert(1)>.log"],
                )
                self.assertTrue(server.job_manager.wait_idle(timeout=5.0))

                # Verify both logs were parsed and correlated
                st_inv, _, inv_bytes = self._request(port, "GET", "/api/investigation")
                self.assertEqual(st_inv, 200)
                inv = json.loads(inv_bytes)
                self.assertEqual(inv["summary"]["total_events"], 2)
                self.assertEqual(inv["attacker_profiles"][0]["src_ip"], "203.0.113.77")

                # Verify XSS-crafted filename is escaped in HTML and Markdown exports
                _, _, html_after = self._request(port, "GET", "/")
                self.assertNotIn("<img src=x onerror=alert(1)>", html_after.decode("utf-8"))

                st_md, _, md_bytes = self._request(
                    port,
                    "POST",
                    "/api/export",
                    headers={"Content-Type": "application/json", "X-LogSieve-Token": token},
                    body=json.dumps({"format": "md"}).encode("utf-8"),
                )
                self.assertEqual(st_md, 200)
                md_text = md_bytes.decode("utf-8")
                self.assertNotIn("<img src=x onerror=alert(1)>", md_text)
                self.assertIn("&lt;img src=x onerror=alert(1)&gt;.log", md_text)
            finally:
                server.shutdown()
                server.server_close()

    def test_upload_size_limit_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wb.db"
            server = launch_workbench(
                run_investigation([], targets=[]),
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                open_browser=False,
                block=False,
                max_upload_bytes=128,
            )
            try:
                port = server.server_address[1]
                ct, body = self._build_multipart(
                    fields={"log_format": "auto"},
                    files=[("files", "big.log", b"A" * 512)],
                )
                st, _, err_bytes = self._request(
                    port,
                    "POST",
                    "/api/hunt",
                    headers={
                        "Content-Type": ct,
                        "Content-Length": str(len(body)),
                        "X-LogSieve-Token": server.session_token,
                    },
                    body=body,
                )
                self.assertEqual(st, 413)
                self.assertIn("max upload limit", err_bytes.decode("utf-8"))
            finally:
                server.shutdown()
                server.server_close()

    def test_api_hunt_sse_history_and_all_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            db_path = tmp_path / "wb.db"
            log_file = tmp_path / "access.log"
            log_file.write_text(
                "\n".join(
                    [
                        '203.0.113.45 - - [07/Dec/2026:17:00:00 +0000] "GET /.env HTTP/1.1" 404 128 "-" "ffuf/v2.0"',
                        '203.0.113.45 - - [07/Dec/2026:17:00:10 +0000] "GET /items?id=1%27%20UNION%20SELECT%201%2C2-- HTTP/1.1" 500 256 "-" "sqlmap/1.8"',
                        '203.0.113.45 - - [07/Dec/2026:17:00:20 +0000] "GET /uploads/shell.php?cmd=id HTTP/1.1" 200 64 "-" "curl/8.0"',
                    ]
                ),
                encoding="utf-8",
            )

            server = launch_workbench(
                run_investigation([], targets=[]),
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                open_browser=False,
                block=False,
            )
            try:
                port = server.server_address[1]
                token = server.session_token

                # Verify SSE /api/stream delivers initial status event
                sse_conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    sse_conn.request("GET", "/api/stream")
                    sse_resp = sse_conn.getresponse()
                    self.assertEqual(sse_resp.status, 200)
                    self.assertIn("text/event-stream", sse_resp.getheader("Content-Type", ""))
                    first_chunk = sse_resp.fp.readline() + sse_resp.fp.readline()
                    self.assertIn(b"event: status", first_chunk)
                finally:
                    sse_conn.close()

                # Launch hunt via POST /api/hunt using file path
                st_hunt, _, hunt_data = self._request(
                    port,
                    "POST",
                    "/api/hunt",
                    headers={
                        "Content-Type": "application/json",
                        "X-LogSieve-Token": token,
                    },
                    body=json.dumps(
                        {
                            "source_path": str(log_file),
                            "log_format": "auto",
                            "hunt_category": "all",
                            "min_score": 30,
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(st_hunt, 202)
                self.assertEqual(json.loads(hunt_data)["status"], "started")
                self.assertTrue(server.job_manager.wait_idle(timeout=5.0))

                # Verify active investigation populated
                st_inv, _, inv_data = self._request(port, "GET", "/api/investigation")
                self.assertEqual(st_inv, 200)
                inv_json = json.loads(inv_data)
                first_inv_id = inv_json["investigation_id"]
                self.assertEqual(inv_json["summary"]["total_events"], 3)
                self.assertEqual(inv_json["attacker_profiles"][0]["src_ip"], "203.0.113.45")

                # Launch second hunt via pasted raw_logs
                st_raw, _, _ = self._request(
                    port,
                    "POST",
                    "/api/hunt",
                    headers={
                        "Content-Type": "application/json",
                        "X-LogSieve-Token": token,
                    },
                    body=json.dumps(
                        {
                            "raw_logs": "Dec  7 18:00:01 host sshd[10]: Failed password for root from 198.51.100.99 port 2222 ssh2\n"
                            * 5,
                            "log_format": "auth",
                            "min_score": 30,
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(st_raw, 202)
                self.assertTrue(server.job_manager.wait_idle(timeout=5.0))

                # Check history & reload first investigation
                st_hist, _, hist_data = self._request(port, "GET", "/api/investigations")
                self.assertEqual(st_hist, 200)
                hist_list = json.loads(hist_data)["investigations"]
                self.assertGreaterEqual(len(hist_list), 2)

                st_load, _, loaded_data = self._request(port, "GET", f"/api/investigations/{first_inv_id}")
                self.assertEqual(st_load, 200)
                self.assertEqual(json.loads(loaded_data)["investigation_id"], first_inv_id)

                # Stop endpoint returns clean 200 when idle
                st_stop, _, stop_data = self._request(
                    port,
                    "POST",
                    "/api/hunt/stop",
                    headers={"X-LogSieve-Token": token},
                    body=b"{}",
                )
                self.assertEqual(st_stop, 200)
                self.assertEqual(json.loads(stop_data)["status"], "idle")

                # Download all 4 report formats via /api/export
                for fmt, expected_ct in (
                    ("json", "application/json"),
                    ("csv", "text/csv"),
                    ("stix", "application/stix+json"),
                    ("md", "text/markdown"),
                ):
                    st_exp, exp_headers, exp_bytes = self._request(
                        port,
                        "POST",
                        "/api/export",
                        headers={
                            "Content-Type": "application/json",
                            "X-LogSieve-Token": token,
                        },
                        body=json.dumps({"format": fmt, "investigation_id": first_inv_id}).encode("utf-8"),
                    )
                    self.assertEqual(st_exp, 200)
                    self.assertIn(expected_ct, exp_headers["content-type"])
                    self.assertIn("attachment; filename=", exp_headers["content-disposition"])
                    self.assertGreater(len(exp_bytes), 20)
            finally:
                server.shutdown()
                server.server_close()

    def _build_multipart(
        self,
        fields: dict[str, str],
        files: list[tuple[str, str, bytes]],
    ) -> tuple[str, bytes]:
        boundary = "----LogSieveTestBoundary7d9f2a"
        buf = io.BytesIO()
        for key, val in fields.items():
            buf.write(f"--{boundary}\r\n".encode("ascii"))
            buf.write(f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode("utf-8"))
            buf.write(val.encode("utf-8"))
            buf.write(b"\r\n")
        for field_name, filename, content in files:
            buf.write(f"--{boundary}\r\n".encode("ascii"))
            buf.write(
                f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
                f"Content-Type: application/octet-stream\r\n\r\n".encode("utf-8")
            )
            buf.write(content)
            buf.write(b"\r\n")
        buf.write(f"--{boundary}--\r\n".encode("ascii"))
        return f"multipart/form-data; boundary={boundary}", buf.getvalue()

    def test_dropzone_ui_and_multipart_gz_upload_with_xss_filename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wb.db"
            server = launch_workbench(
                run_investigation([], targets=[]),
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                open_browser=False,
                block=False,
            )
            try:
                port = server.server_address[1]
                token = server.session_token

                # Verify Dropzone + hidden file input + collapsed server path toggle in UI
                st_ui, _, ui_bytes = self._request(port, "GET", "/")
                self.assertEqual(st_ui, 200)
                ui_html = ui_bytes.decode("utf-8")
                self.assertIn('id="log-dropzone"', ui_html)
                self.assertIn('id="log-file-input"', ui_html)
                self.assertIn('id="toggle-server-path-btn"', ui_html)
                self.assertIn('id="server-path-wrap" class="server-path-wrap" style="display:none"', ui_html)

                # Build compressed .gz log and plain .log with XSS-crafted filename
                gz_buf = io.BytesIO()
                with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gz:
                    gz.write(
                        b'203.0.113.77 - - [07/Dec/2026:19:00:00 +0000] "GET /.env HTTP/1.1" 404 128 "-" "ffuf/v2.0"\n'
                    )
                plain_bytes = (
                    b'203.0.113.77 - - [07/Dec/2026:19:00:10 +0000] '
                    b'"GET /items?id=1%27%20UNION%20SELECT%201%2C2-- HTTP/1.1" 500 256 "-" "sqlmap/1.8"\n'
                )

                content_type, body = self._build_multipart(
                    fields={"log_format": "auto", "hunt_category": "all", "min_score": "30"},
                    files=[
                        ("files", "access.log.gz", gz_buf.getvalue()),
                        ("files", "../../<img src=x onerror=alert(1)>.log", plain_bytes),
                    ],
                )

                # Missing token rejected on multipart upload
                st_no_tok, _, _ = self._request(
                    port,
                    "POST",
                    "/api/hunt",
                    headers={"Content-Type": content_type, "Content-Length": str(len(body))},
                    body=body,
                )
                self.assertEqual(st_no_tok, 403)

                # Valid token processes both .gz and plain uploaded logs
                st_ok, _, resp_bytes = self._request(
                    port,
                    "POST",
                    "/api/hunt",
                    headers={
                        "Content-Type": content_type,
                        "Content-Length": str(len(body)),
                        "X-LogSieve-Token": token,
                    },
                    body=body,
                )
                self.assertEqual(st_ok, 202)
                resp_json = json.loads(resp_bytes)
                self.assertEqual(resp_json["status"], "started")
                self.assertEqual(
                    resp_json["targets"],
                    ["access.log.gz", "<img src=x onerror=alert(1)>.log"],
                )
                self.assertTrue(server.job_manager.wait_idle(timeout=5.0))

                # Verify both logs were parsed and correlated
                st_inv, _, inv_bytes = self._request(port, "GET", "/api/investigation")
                self.assertEqual(st_inv, 200)
                inv = json.loads(inv_bytes)
                self.assertEqual(inv["summary"]["total_events"], 2)
                self.assertEqual(inv["attacker_profiles"][0]["src_ip"], "203.0.113.77")

                # Verify XSS-crafted filename is escaped in HTML and Markdown exports
                _, _, html_after = self._request(port, "GET", "/")
                self.assertNotIn("<img src=x onerror=alert(1)>", html_after.decode("utf-8"))

                st_md, _, md_bytes = self._request(
                    port,
                    "POST",
                    "/api/export",
                    headers={"Content-Type": "application/json", "X-LogSieve-Token": token},
                    body=json.dumps({"format": "md"}).encode("utf-8"),
                )
                self.assertEqual(st_md, 200)
                md_text = md_bytes.decode("utf-8")
                self.assertNotIn("<img src=x onerror=alert(1)>", md_text)
                self.assertIn("&lt;img src=x onerror=alert(1)&gt;.log", md_text)
            finally:
                server.shutdown()
                server.server_close()

    def test_upload_size_limit_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wb.db"
            server = launch_workbench(
                run_investigation([], targets=[]),
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                open_browser=False,
                block=False,
                max_upload_bytes=128,
            )
            try:
                port = server.server_address[1]
                ct, body = self._build_multipart(
                    fields={"log_format": "auto"},
                    files=[("files", "big.log", b"A" * 512)],
                )
                st, _, err_bytes = self._request(
                    port,
                    "POST",
                    "/api/hunt",
                    headers={
                        "Content-Type": ct,
                        "Content-Length": str(len(body)),
                        "X-LogSieve-Token": server.session_token,
                    },
                    body=body,
                )
                self.assertEqual(st, 413)
                self.assertIn("max upload limit", err_bytes.decode("utf-8"))
            finally:
                server.shutdown()
                server.server_close()
