"""Backwards-compatible wrapper around the upgraded Dark SOC Workbench."""

from __future__ import annotations

from pathlib import Path

from logsieve.models import InvestigationResult
from logsieve.storage.timeline_db import DEFAULT_DB_PATH
from logsieve.web.server import LogSieveHTTPServer, launch_workbench
from logsieve.web.ui import render_workbench_html


def render_dashboard_html(result: InvestigationResult, *, session_token: str = "") -> str:
    """Render the Dark SOC Workbench HTML."""
    return render_workbench_html(result, session_token=session_token)


def launch_dashboard(
    result: InvestigationResult | None = None,
    *,
    db_path: str | Path = DEFAULT_DB_PATH,
    host: str = "127.0.0.1",
    port: int = 8877,
    open_browser: bool = True,
    block: bool = True,
) -> LogSieveHTTPServer:
    """Start the localhost Dark SOC Threat Hunting Workbench server."""
    return launch_workbench(
        result,
        db_path=db_path,
        host=host,
        port=port,
        open_browser=open_browser,
        block=block,
    )
