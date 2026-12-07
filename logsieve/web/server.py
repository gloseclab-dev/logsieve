"""Hardened localhost HTTP + SSE server for the LogSieve Dark SOC Workbench."""

from __future__ import annotations

import base64
import binascii
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import queue
import re
import secrets
import shutil
import sys
import tempfile
import threading
from typing import Any
from urllib.parse import unquote, urlsplit
import webbrowser

from logsieve.io.report_exporter import EXPORT_FORMATS
from logsieve.models import InvestigationResult
from logsieve.storage.timeline_db import DEFAULT_DB_PATH
from logsieve.web.jobs import HuntJobManager
from logsieve.web.ui import render_workbench_html

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8877

_ALLOWED_BIND_HOSTS = {"127.0.0.1", "localhost", "::1"}
_ALLOWED_HOST_HEADER_RE = re.compile(r"^(?:127\.0\.0\.1|localhost)(?::\d{1,5})?$", re.IGNORECASE)
_MAX_BODY_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_UPLOAD_BYTES = 64 * 1024 * 1024
_BOUNDARY_RE = re.compile(r'boundary=(?:"([^"]+)"|([^;\s]+))', re.IGNORECASE)
_DISP_NAME_RE = re.compile(r'name="([^"]*)"', re.IGNORECASE)
_DISP_FILENAME_RE = re.compile(r'filename="([^"]*)"', re.IGNORECASE)

_EXPORT_CONTENT_TYPES = {
    "json": ("application/json; charset=utf-8", "json"),
    "csv": ("text/csv; charset=utf-8", "csv"),
    "stix": ("application/stix+json; charset=utf-8", "stix.json"),
    "md": ("text/markdown; charset=utf-8", "md"),
}

_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


def is_valid_localhost_host_header(host_header: str | None) -> bool:
    """Validate Host header strictly against 127.0.0.1 or localhost."""
    if not host_header:
        return False
    cleaned = host_header.strip()
    if not _ALLOWED_HOST_HEADER_RE.match(cleaned):
        return False
    if ":" in cleaned:
        _, port_str = cleaned.rsplit(":", 1)
        port_num = int(port_str)
        if port_num < 1 or port_num > 65535:
            return False
    return True


def _sanitize_upload_filename(raw_name: str, index: int) -> tuple[str, str]:
    """Return (display_name, safe_disk_name) preserving .gz/.log extensions."""
    base = Path(raw_name.replace("\\", "/")).name.strip()
    display_name = "".join(ch for ch in base if ch >= " " and ch != "\x7f") or f"upload_{index}.log"
    safe_disk = re.sub(r"[^A-Za-z0-9._-]", "_", display_name)
    if not safe_disk or safe_disk in (".", ".."):
        safe_disk = f"upload_{index}.log"
    return display_name, f"{index:03d}_{safe_disk}"


def _parse_multipart_parts(content_type: str, body: bytes) -> list[tuple[str, str | None, bytes]]:
    """Parse RFC 7578 multipart/form-data body preserving exact binary bytes."""
    match = _BOUNDARY_RE.search(content_type)
    if not match:
        raise ValueError("Missing multipart boundary.")
    boundary = (match.group(1) or match.group(2)).encode("latin-1")
    delimiter = b"--" + boundary
    chunks = body.split(delimiter)
    parts: list[tuple[str, str | None, bytes]] = []

    for chunk in chunks[1:]:
        if chunk.startswith(b"--"):
            break
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        elif chunk.startswith(b"\n"):
            chunk = chunk[1:]
        if chunk.endswith(b"\r\n"):
            chunk = chunk[:-2]
        elif chunk.endswith(b"\n"):
            chunk = chunk[:-1]

        sep_idx = chunk.find(b"\r\n\r\n")
        sep_len = 4
        if sep_idx == -1:
            sep_idx = chunk.find(b"\n\n")
            sep_len = 2
        if sep_idx == -1:
            continue

        header_bytes = chunk[:sep_idx]
        payload = chunk[sep_idx + sep_len :]
        header_text = header_bytes.decode("utf-8", errors="replace")

        name_match = _DISP_NAME_RE.search(header_text)
        if not name_match:
            continue
        field_name = name_match.group(1)
        fn_match = _DISP_FILENAME_RE.search(header_text)
        filename = fn_match.group(1) if fn_match else None
        parts.append((field_name, filename, payload))

    return parts


class LogSieveHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer holding session token, job manager, and shutdown signal."""

    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        job_manager: HuntJobManager,
        session_token: str,
        max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
    ) -> None:
        self.job_manager = job_manager
        self.session_token = session_token
        self.max_upload_bytes = max_upload_bytes
        self.shutdown_event = threading.Event()
        super().__init__(server_address, _WorkbenchRequestHandler)

    def shutdown(self) -> None:
        self.shutdown_event.set()
        super().shutdown()

    def server_close(self) -> None:
        self.shutdown_event.set()
        super().server_close()

    def handle_error(self, request: Any, client_address: Any) -> None:
        _, exc, _ = sys.exc_info()
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


class _WorkbenchRequestHandler(BaseHTTPRequestHandler):
    server: LogSieveHTTPServer

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_security_headers(self, *, is_html: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if is_html:
            self.send_header("Content-Security-Policy", _CSP_HEADER)

    def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _validate_host(self) -> bool:
        if not is_valid_localhost_host_header(self.headers.get("Host")):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Forbidden: invalid Host header (localhost/127.0.0.1 only)."},
            )
            return False
        return True

    def _validate_token(self) -> bool:
        provided = self.headers.get("X-LogSieve-Token", "")
        if not provided or not hmac.compare_digest(provided, self.server.session_token):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Forbidden: missing or invalid X-LogSieve-Token."},
            )
            return False
        return True

    def _read_body_bytes(self, max_bytes: int) -> bytes | None:
        raw_len = self.headers.get("Content-Length", "0").strip()
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length."})
            return None
        if length < 0 or length > max_bytes:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": f"Payload exceeds max upload limit ({max_bytes} bytes)."},
            )
            return None
        if length == 0:
            return b""
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _read_json_body(self, max_bytes: int = _MAX_BODY_BYTES) -> dict[str, Any] | None:
        raw = self._read_body_bytes(max_bytes)
        if raw is None:
            return None
        if not raw:
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Malformed JSON body."})
            return None
        if not isinstance(parsed, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON object expected."})
            return None
        return parsed

    def _parse_hunt_request(self) -> tuple[dict[str, Any], list[Path], list[str], Path | None] | None:
        """Parse /api/hunt from multipart/form-data, raw binary, or JSON."""
        content_type = self.headers.get("Content-Type", "")
        ct_lower = content_type.lower()

        if "multipart/form-data" in ct_lower:
            raw = self._read_body_bytes(self.server.max_upload_bytes)
            if raw is None:
                return None
            try:
                parts = _parse_multipart_parts(content_type, raw)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return None

            fields: dict[str, Any] = {}
            file_parts: list[tuple[str, bytes]] = []
            for field_name, filename, payload in parts:
                if filename is not None:
                    if filename or payload:
                        file_parts.append((filename or "upload.log", payload))
                else:
                    fields[field_name] = payload.decode("utf-8", errors="replace")

            uploaded_paths: list[Path] = []
            display_targets: list[str] = []
            cleanup_dir: Path | None = None
            if file_parts:
                cleanup_dir = Path(tempfile.mkdtemp(prefix="logsieve_upload_"))
                try:
                    for idx, (raw_name, data) in enumerate(file_parts, start=1):
                        display_name, safe_disk = _sanitize_upload_filename(raw_name, idx)
                        dest = cleanup_dir / safe_disk
                        dest.write_bytes(data)
                        uploaded_paths.append(dest)
                        display_targets.append(display_name)
                except Exception:
                    shutil.rmtree(cleanup_dir, ignore_errors=True)
                    raise
            return fields, uploaded_paths, display_targets, cleanup_dir

        if "application/octet-stream" in ct_lower or "application/gzip" in ct_lower:
            raw = self._read_body_bytes(self.server.max_upload_bytes)
            if raw is None:
                return None
            raw_name = self.headers.get("X-LogSieve-Filename", "upload.log")
            cleanup_dir = Path(tempfile.mkdtemp(prefix="logsieve_upload_"))
            display_name, safe_disk = _sanitize_upload_filename(raw_name, 1)
            dest = cleanup_dir / safe_disk
            dest.write_bytes(raw)
            return {}, [dest], [display_name], cleanup_dir

        body = self._read_json_body(self.server.max_upload_bytes)
        if body is None:
            return None

        uploaded_paths = []
        display_targets = []
        cleanup_dir = None
        raw_uploads = body.get("uploaded_files")
        if isinstance(raw_uploads, list) and raw_uploads:
            cleanup_dir = Path(tempfile.mkdtemp(prefix="logsieve_upload_"))
            try:
                for idx, item in enumerate(raw_uploads, start=1):
                    if not isinstance(item, dict):
                        continue
                    raw_name = str(item.get("filename", f"upload_{idx}.log"))
                    b64_data = str(item.get("content_base64", ""))
                    try:
                        decoded = base64.b64decode(b64_data, validate=True)
                    except binascii.Error as exc:
                        raise ValueError("Invalid base64 upload content.") from exc
                    display_name, safe_disk = _sanitize_upload_filename(raw_name, idx)
                    dest = cleanup_dir / safe_disk
                    dest.write_bytes(decoded)
                    uploaded_paths.append(dest)
                    display_targets.append(display_name)
            except ValueError as exc:
                shutil.rmtree(cleanup_dir, ignore_errors=True)
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return None
            except Exception:
                shutil.rmtree(cleanup_dir, ignore_errors=True)
                raise

        return body, uploaded_paths, display_targets, cleanup_dir

    def do_GET(self) -> None:  # noqa: N802
        if not self._validate_host():
            return

        path = urlsplit(self.path).path

        if path == "/":
            html_bytes = render_workbench_html(
                self.server.job_manager.get_current_result(),
                session_token=self.server.session_token,
            ).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self._send_security_headers(is_html=True)
            self.end_headers()
            self.wfile.write(html_bytes)
            return

        if path == "/api/investigation":
            self._send_json(HTTPStatus.OK, self.server.job_manager.get_current_dict())
            return

        if path == "/api/investigations":
            items = self.server.job_manager.list_investigations()
            self._send_json(HTTPStatus.OK, {"investigations": items})
            return

        if path.startswith("/api/investigations/"):
            inv_id = unquote(path[len("/api/investigations/") :]).strip("/")
            if not inv_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing investigation ID."})
                return
            loaded = self.server.job_manager.load_investigation(inv_id)
            if loaded is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Investigation '{inv_id}' not found."})
                return
            self._send_json(HTTPStatus.OK, loaded)
            return

        if path == "/api/stream":
            self._handle_sse_stream()
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    def do_POST(self) -> None:  # noqa: N802
        if not self._validate_host():
            return
        if not self._validate_token():
            return

        path = urlsplit(self.path).path

        if path == "/api/hunt":
            parsed = self._parse_hunt_request()
            if parsed is None:
                return
            fields, uploaded_paths, display_targets, cleanup_dir = parsed
            try:
                raw_min_score = fields.get("min_score", 30)
                min_score = int(raw_min_score) if raw_min_score not in (None, "") else 30
                info = self.server.job_manager.start_hunt(
                    source_path=fields.get("source_path"),
                    raw_logs=fields.get("raw_logs"),
                    uploaded_paths=uploaded_paths,
                    display_targets=display_targets,
                    cleanup_dir=cleanup_dir,
                    log_format=str(fields.get("log_format", "auto") or "auto"),
                    hunt_category=str(fields.get("hunt_category", "all") or "all"),
                    min_score=min_score,
                    target_ip=fields.get("target_ip"),
                )
            except FileNotFoundError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            except RuntimeError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.ACCEPTED, info)
            return

        if path == "/api/hunt/stop":
            status = self.server.job_manager.stop_hunt()
            self._send_json(HTTPStatus.OK, status)
            return

        if path == "/api/export":
            body = self._read_json_body()
            if body is None:
                return
            fmt = str(body.get("format", "json")).lower()
            if fmt not in EXPORT_FORMATS:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unsupported format '{fmt}'."})
                return
            inv_id = body.get("investigation_id")
            try:
                resolved_id, content = self.server.job_manager.export_investigation(
                    fmt,
                    investigation_id=str(inv_id) if inv_id else None,
                )
            except FileNotFoundError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return

            content_type, ext = _EXPORT_CONTENT_TYPES[fmt]
            safe_filename = re.sub(r"[^A-Za-z0-9_.-]", "_", resolved_id)
            payload = content.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header(
                "Content-Disposition",
                f'attachment; filename="logsieve-{safe_filename}.{ext}"',
            )
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(payload)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    def _handle_sse_stream(self) -> None:
        self.close_connection = True
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self._send_security_headers()
        self.end_headers()

        q = self.server.job_manager.subscribe()
        try:
            while not self.server.shutdown_event.is_set():
                try:
                    event_name, data = q.get(timeout=0.5)
                    frame = f"event: {event_name}\ndata: {json.dumps(data)}\n\n".encode("utf-8")
                except queue.Empty:
                    frame = b": keepalive\n\n"
                self.wfile.write(frame)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            self.server.job_manager.unsubscribe(q)


def launch_workbench(
    result: InvestigationResult | None = None,
    *,
    db_path: str | Path = DEFAULT_DB_PATH,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    open_browser: bool = True,
    block: bool = True,
    session_token: str | None = None,
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
) -> LogSieveHTTPServer:
    """Start the hardened localhost Dark SOC Threat Hunting Workbench server."""
    if host not in _ALLOWED_BIND_HOSTS:
        raise ValueError(f"Refusing to bind non-localhost address: {host}")

    token = session_token or secrets.token_urlsafe(32)
    job_manager = HuntJobManager(initial_result=result, db_path=db_path)
    server = LogSieveHTTPServer(
        (host, port),
        job_manager=job_manager,
        session_token=token,
        max_upload_bytes=max_upload_bytes,
    )
    actual_port = server.server_address[1]
    url = f"http://{host}:{actual_port}/"

    if open_browser:
        webbrowser.open(url)

    if block:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()
            server.server_close()
    else:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

    return server
