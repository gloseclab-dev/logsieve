"""Live SSE threat hunting job runner and SQLite investigation history manager."""

from __future__ import annotations

from itertools import chain
from pathlib import Path
import queue
import shutil
import threading
import time
from typing import Any, Iterator
import uuid

from logsieve.hunters.correlator import run_investigation
from logsieve.hunters.rules import HUNT_CATEGORIES, evaluate_event_rules
from logsieve.io.report_exporter import (
    db_record_to_investigation,
    export_report,
    investigation_to_dict,
)
from logsieve.models import InvestigationResult, LogEvent
from logsieve.parsers import VALID_FORMATS, detect_format, stream_directory, stream_file
from logsieve.parsers.json_events import parse_json_line
from logsieve.parsers.linux_auth import parse_linux_auth_line
from logsieve.parsers.web_access import parse_web_access_line
from logsieve.storage.timeline_db import DEFAULT_DB_PATH, TimelineDB


def _stream_raw_logs(raw_logs: str, log_format: str) -> Iterator[LogEvent]:
    """Stream normalized LogEvent objects from pasted raw log text."""
    lines = [line for line in raw_logs.splitlines() if line.strip()]
    if not lines:
        return
    fmt = detect_format(lines[:25]) if log_format == "auto" else log_format
    for idx, line in enumerate(lines, start=1):
        event: LogEvent | None = None
        if fmt in ("nginx", "apache"):
            event = parse_web_access_line(line, source_file="<pasted>", line_number=idx, log_format=fmt)
        elif fmt == "auth":
            event = parse_linux_auth_line(line, source_file="<pasted>", line_number=idx)
        elif fmt == "jsonl":
            event = parse_json_line(line, source_file="<pasted>", line_number=idx)
        if event is not None:
            yield event


class HuntJobManager:
    """Manages active threat-hunting jobs, SSE subscribers, and SQLite history."""

    def __init__(
        self,
        *,
        initial_result: InvestigationResult | None = None,
        db_path: str | Path = DEFAULT_DB_PATH,
    ) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self._current_result: InvestigationResult = initial_result or run_investigation([], targets=[])
        self._subscribers: list[queue.Queue[tuple[str, dict[str, Any]]]] = []

        self._running = False
        self._job_id: str | None = None
        self._cancel_event = threading.Event()
        self._worker: threading.Thread | None = None
        self._events_processed = 0
        self._lines_per_sec = 0.0
        self._alerts_emitted = 0

    def get_current_result(self) -> InvestigationResult:
        with self._lock:
            return self._current_result

    def get_current_dict(self) -> dict[str, Any]:
        with self._lock:
            return investigation_to_dict(self._current_result)

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self._running,
                "job_id": self._job_id,
                "events_processed": self._events_processed,
                "lines_per_sec": round(self._lines_per_sec, 1),
                "alerts_emitted": self._alerts_emitted,
                "current_investigation_id": self._current_result.investigation_id,
            }

    def subscribe(self) -> queue.Queue[tuple[str, dict[str, Any]]]:
        q: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=256)
        with self._lock:
            self._subscribers.append(q)
            q.put(("status", self.get_status()))
        return q

    def unsubscribe(self, q: queue.Queue[tuple[str, dict[str, Any]]]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def _broadcast(self, event_name: str, payload: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait((event_name, payload))
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait((event_name, payload))
                except queue.Empty:
                    pass

    def start_hunt(
        self,
        *,
        source_path: str | None = None,
        raw_logs: str | None = None,
        uploaded_paths: list[Path] | None = None,
        display_targets: list[str] | None = None,
        cleanup_dir: Path | None = None,
        log_format: str = "auto",
        hunt_category: str = "all",
        min_score: int = 30,
        target_ip: str | None = None,
    ) -> dict[str, Any]:
        """Validate parameters and launch a background threat-hunting job."""
        try:
            if log_format not in VALID_FORMATS:
                raise ValueError(f"Invalid format '{log_format}'. Expected one of {VALID_FORMATS}")
            if hunt_category not in HUNT_CATEGORIES:
                raise ValueError(f"Invalid hunt category '{hunt_category}'. Expected one of {HUNT_CATEGORIES}")
            if min_score < 0 or min_score > 100:
                raise ValueError("min_score must be between 0 and 100")

            clean_source = (source_path or "").strip()
            clean_raw = raw_logs or ""
            files_list = list(uploaded_paths or [])

            if not files_list and not clean_source and not clean_raw.strip():
                raise ValueError("Select/drop log files, provide a server path, or paste raw log lines.")

            targets: list[str] = []
            if files_list:
                for fp in files_list:
                    if not fp.is_file():
                        raise FileNotFoundError(f"Uploaded file not found: {fp}")
                targets.extend(display_targets or [fp.name for fp in files_list])
            elif clean_source:
                path_obj = Path(clean_source)
                if not path_obj.exists():
                    raise FileNotFoundError(f"Target path not found: {clean_source}")
                targets.append(clean_source)
            else:
                targets.append("<pasted-logs>")

            with self._lock:
                if self._running:
                    raise RuntimeError("A hunt job is already running.")
                job_id = uuid.uuid4().hex[:10]
                self._running = True
                self._job_id = job_id
                self._cancel_event.clear()
                self._events_processed = 0
                self._lines_per_sec = 0.0
                self._alerts_emitted = 0

                self._worker = threading.Thread(
                    target=self._run_job,
                    kwargs={
                        "job_id": job_id,
                        "source_path": clean_source,
                        "raw_logs": clean_raw,
                        "uploaded_paths": files_list,
                        "cleanup_dir": cleanup_dir,
                        "targets": targets,
                        "log_format": log_format,
                        "hunt_category": hunt_category,
                        "min_score": min_score,
                        "target_ip": (target_ip or "").strip() or None,
                    },
                    daemon=True,
                )
                self._worker.start()

            return {"job_id": job_id, "status": "started", "targets": targets}
        except Exception:
            if cleanup_dir is not None:
                shutil.rmtree(cleanup_dir, ignore_errors=True)
            raise

    def stop_hunt(self) -> dict[str, Any]:
        """Request cooperative cancellation of the currently running hunt."""
        with self._lock:
            if not self._running:
                return {"status": "idle", "job_id": None}
            self._cancel_event.set()
            return {"status": "stopping", "job_id": self._job_id}

    def wait_idle(self, timeout: float = 5.0) -> bool:
        """Wait for the active background hunt thread to finish."""
        with self._lock:
            worker = self._worker
        if worker is None:
            return True
        worker.join(timeout=timeout)
        return not worker.is_alive()

    def _run_job(
        self,
        *,
        job_id: str,
        source_path: str,
        raw_logs: str,
        uploaded_paths: list[Path],
        cleanup_dir: Path | None,
        targets: list[str],
        log_format: str,
        hunt_category: str,
        min_score: int,
        target_ip: str | None,
    ) -> None:
        started = time.monotonic()
        collected: list[LogEvent] = []
        alerts_sent = 0

        self._broadcast("status", self.get_status())

        try:
            if uploaded_paths:
                stream = chain.from_iterable(
                    stream_file(fp, log_format=log_format) for fp in uploaded_paths
                )
            elif source_path:
                p = Path(source_path)
                stream = (
                    stream_directory(p, log_format=log_format)
                    if p.is_dir()
                    else stream_file(p, log_format=log_format)
                )
            else:
                stream = _stream_raw_logs(raw_logs, log_format)

            for idx, ev in enumerate(stream, start=1):
                if self._cancel_event.is_set():
                    self._broadcast(
                        "cancelled",
                        {
                            "job_id": job_id,
                            "events_processed": idx - 1,
                        },
                    )
                    return

                if target_ip and ev.src_ip != target_ip:
                    continue

                collected.append(ev)
                elapsed = max(time.monotonic() - started, 0.001)
                rate = idx / elapsed

                for finding in evaluate_event_rules(ev):
                    if hunt_category != "all" and finding.category != hunt_category:
                        continue
                    if finding.severity in ("high", "critical") and alerts_sent < 100:
                        alerts_sent += 1
                        self._broadcast(
                            "alert",
                            {
                                "job_id": job_id,
                                "timestamp": finding.timestamp.isoformat(),
                                "src_ip": finding.src_ip,
                                "severity": finding.severity,
                                "category": finding.category,
                                "title": finding.title,
                                "mitre_id": finding.mitre_id,
                                "indicator": finding.indicator,
                            },
                        )

                if idx % 25 == 0:
                    with self._lock:
                        self._events_processed = idx
                        self._lines_per_sec = rate
                        self._alerts_emitted = alerts_sent
                    self._broadcast(
                        "progress",
                        {
                            "job_id": job_id,
                            "events_processed": idx,
                            "lines_per_sec": round(rate, 1),
                            "alerts_emitted": alerts_sent,
                        },
                    )

            if self._cancel_event.is_set():
                self._broadcast(
                    "cancelled",
                    {"job_id": job_id, "events_processed": len(collected)},
                )
                return

            result = run_investigation(
                collected,
                targets=targets,
                hunt_category=hunt_category,
                min_score=min_score,
                target_ip=target_ip,
            )
            TimelineDB(self.db_path).save_investigation(result)

            elapsed = max(time.monotonic() - started, 0.001)
            final_rate = len(collected) / elapsed

            with self._lock:
                self._current_result = result
                self._events_processed = result.total_events
                self._lines_per_sec = final_rate
                self._alerts_emitted = alerts_sent

            self._broadcast(
                "complete",
                {
                    "job_id": job_id,
                    "investigation_id": result.investigation_id,
                    "total_events": result.total_events,
                    "total_findings": result.total_findings,
                    "attacker_count": len(result.attacker_profiles),
                    "lines_per_sec": round(final_rate, 1),
                },
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            self._broadcast("error", {"job_id": job_id, "message": str(exc)})
        finally:
            if cleanup_dir is not None:
                shutil.rmtree(cleanup_dir, ignore_errors=True)
            with self._lock:
                self._running = False
                self._job_id = None
            self._broadcast("status", self.get_status())

    def list_investigations(self) -> list[dict[str, Any]]:
        """List saved investigations from SQLite."""
        return TimelineDB(self.db_path).list_investigations(limit=50)

    def load_investigation(self, investigation_id: str, *, set_active: bool = True) -> dict[str, Any] | None:
        """Load a persisted investigation by ID and return normalized API dict."""
        record = TimelineDB(self.db_path).get_investigation(investigation_id)
        if record is None:
            return None
        restored = db_record_to_investigation(record)
        if set_active:
            with self._lock:
                self._current_result = restored
        return investigation_to_dict(restored)

    def export_investigation(self, fmt: str, investigation_id: str | None = None) -> tuple[str, str]:
        """Export current or persisted investigation into json, csv, stix, or md."""
        with self._lock:
            current = self._current_result

        target_result: InvestigationResult | None = None
        if not investigation_id or investigation_id == current.investigation_id:
            target_result = current
        else:
            record = TimelineDB(self.db_path).get_investigation(investigation_id)
            if record is not None:
                target_result = db_record_to_investigation(record)

        if target_result is None:
            raise FileNotFoundError(f"Investigation '{investigation_id}' not found.")

        return target_result.investigation_id, export_report(target_result, fmt)
