"""Web workbench package for LogSieve."""

from __future__ import annotations

from logsieve.web.dashboard import launch_dashboard, render_dashboard_html
from logsieve.web.jobs import HuntJobManager
from logsieve.web.server import (
    LogSieveHTTPServer,
    is_valid_localhost_host_header,
    launch_workbench,
)
from logsieve.web.ui import render_workbench_html

__all__ = [
    "HuntJobManager",
    "LogSieveHTTPServer",
    "is_valid_localhost_host_header",
    "launch_dashboard",
    "launch_workbench",
    "render_dashboard_html",
    "render_workbench_html",
]
