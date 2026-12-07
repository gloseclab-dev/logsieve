"""Command-line interface and TrueColor Dark SOC banner for LogSieve v1.0."""

from __future__ import annotations

import argparse
from itertools import chain
import os
from pathlib import Path
import sys
from typing import Iterable, Sequence

from logsieve import __author__, __org__, __version__
from logsieve.hunters.correlator import run_investigation
from logsieve.hunters.rules import HUNT_CATEGORIES
from logsieve.io.report_exporter import EXPORT_FORMATS, db_record_to_investigation, export_report
from logsieve.models import InvestigationResult, LogEvent
from logsieve.parsers import VALID_FORMATS, stream_directory, stream_file
from logsieve.storage.timeline_db import DEFAULT_DB_PATH, TimelineDB
from logsieve.web.server import launch_workbench

_ANSI_RESET = "\033[0m"
_ANSI_CYAN = "\033[38;2;56;189;248m"
_ANSI_RED = "\033[38;2;244;63;94m"
_ANSI_AMBER = "\033[38;2;251;191;36m"
_ANSI_GREEN = "\033[38;2;52;211;153m"
_ANSI_MUTED = "\033[38;2;148;163;184m"
_ANSI_BOLD = "\033[1m"


def _supports_unicode_and_color(no_color: bool) -> tuple[bool, bool]:
    """Return (use_color, use_unicode) based on flags, env, and stream encoding."""
    if no_color or os.environ.get("NO_COLOR"):
        return False, False
    encoding = (getattr(sys.stdout, "encoding", None) or "").lower()
    use_unicode = "utf" in encoding
    use_color = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
    return use_color, use_unicode


def render_banner(*, no_color: bool = False) -> str:
    """Render the TrueColor Dark SOC banner or pure-ASCII fallback."""
    use_color, use_unicode = _supports_unicode_and_color(no_color)

    if not use_color and not use_unicode:
        return (
            "+==================================================================+\n"
            f"|  LOGSIEVE v{__version__} - Threat Hunting & Digital Forensics Analyzer  |\n"
            f"|  By {__org__} ({__author__}) | Zero-Dependency DFIR Engine           |\n"
            "+==================================================================+"
        )

    if use_unicode:
        top = "╔══════════════════════════════════════════════════════════════════╗"
        mid1 = f"║  LOG SIEVE v{__version__} // DARK SOC THREAT HUNTING & FORENSICS ENGINE   ║"
        mid2 = f"║  Vendor: {__org__} ({__author__}) | Streaming + Correlation + STIX 2.1  ║"
        bot = "╚══════════════════════════════════════════════════════════════════╝"
    else:
        top = "+==================================================================+"
        mid1 = f"|  LOG SIEVE v{__version__} // DARK SOC THREAT HUNTING & FORENSICS ENGINE   |"
        mid2 = f"|  Vendor: {__org__} ({__author__}) | Streaming + Correlation + STIX 2.1  |"
        bot = "+==================================================================+"

    if not use_color:
        return "\n".join((top, mid1, mid2, bot))

    return "\n".join(
        (
            f"{_ANSI_CYAN}{top}{_ANSI_RESET}",
            f"{_ANSI_BOLD}{_ANSI_RED}{mid1}{_ANSI_RESET}",
            f"{_ANSI_MUTED}{mid2}{_ANSI_RESET}",
            f"{_ANSI_CYAN}{bot}{_ANSI_RESET}",
        )
    )


def _score_range(value: str) -> int:
    ivalue = int(value)
    if ivalue < 0 or ivalue > 100:
        raise argparse.ArgumentTypeError("--min-score must be between 0 and 100")
    return ivalue


def build_parser() -> argparse.ArgumentParser:
    """Build the LogSieve CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="logsieve",
        description="LogSieve v1.0 - High-Speed Threat Hunting & Digital Forensics Log Analyzer",
    )
    parser.add_argument(
        "-f",
        "--file",
        dest="file",
        default=None,
        help="Log file path to ingest (supports plain text and .gz compressed logs)",
    )
    parser.add_argument(
        "-d",
        "--dir",
        dest="directory",
        default=None,
        help="Directory of log files to ingest recursively",
    )
    parser.add_argument(
        "--format",
        dest="log_format",
        choices=VALID_FORMATS,
        default="auto",
        help="Force log parser format (default: auto)",
    )
    parser.add_argument(
        "--hunt",
        dest="hunt",
        choices=HUNT_CATEGORIES,
        default="all",
        help="Filter detections by threat category (default: all)",
    )
    parser.add_argument(
        "--min-score",
        dest="min_score",
        type=_score_range,
        default=30,
        help="Minimum attacker risk score threshold 0-100 (default: 30)",
    )
    parser.add_argument(
        "--ip",
        dest="ip",
        default=None,
        help="Focus investigation on a specific source IP",
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help="Launch localhost Dark SOC Dashboard",
    )
    parser.add_argument(
        "--web-port",
        type=int,
        default=8877,
        help="Port for Dark SOC Dashboard (default: 8877)",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the browser when --web is enabled",
    )
    parser.add_argument(
        "--export",
        choices=EXPORT_FORMATS,
        default=None,
        help="Export report format (json, csv, stix, md)",
    )
    parser.add_argument(
        "-o",
        "--output",
        dest="output",
        default=None,
        help="Optional output file path for --export (defaults to stdout)",
    )
    parser.add_argument(
        "--db",
        default=str(DEFAULT_DB_PATH),
        help=f"SQLite investigation database path (default: {DEFAULT_DB_PATH})",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI TrueColor output and use pure-ASCII banner",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"LogSieve v{__version__} by {__org__} ({__author__})",
    )
    return parser


def _render_console_summary(result: InvestigationResult, *, no_color: bool) -> str:
    use_color, _ = _supports_unicode_and_color(no_color)

    def _color(text: str, code: str) -> str:
        return f"{code}{text}{_ANSI_RESET}" if use_color else text

    lines = [
        f"Investigation ID : {result.investigation_id}",
        f"Events Parsed    : {result.total_events}",
        f"Threat Findings  : {result.total_findings}",
        f"Flagged IPs      : {len(result.attacker_profiles)}",
        "",
    ]

    if not result.attacker_profiles:
        lines.append("No source IPs met the minimum threat score threshold.")
        return "\n".join(lines)

    lines.append("Top Threat Actors:")
    for p in result.attacker_profiles:
        sev_label = p.severity.upper()
        if sev_label == "CRITICAL":
            sev_colored = _color(sev_label, _ANSI_RED)
        elif sev_label == "HIGH":
            sev_colored = _color(sev_label, _ANSI_AMBER)
        else:
            sev_colored = _color(sev_label, _ANSI_GREEN)
        lines.append(
            f"  - {p.src_ip:<16} Score: {p.risk_score:>3}/100 [{sev_colored}] "
            f"Findings: {p.finding_count} Categories: {','.join(p.categories)} "
            f"MITRE: {','.join(p.mitre_techniques)}"
        )
        for stage in p.attack_chain[:5]:
            lines.append(
                f"      * [{stage.timestamp.isoformat()}] {stage.stage}: {stage.description}"
            )
    return "\n".join(lines)


def run_cli(argv: Sequence[str] | None = None) -> int:
    """Execute the LogSieve CLI workflow and return a POSIX exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.file and not args.directory and not args.web:
        parser.error("At least one input source (-f/--file or -d/--dir) is required unless --web is set.")

    db = TimelineDB(Path(args.db))
    result: InvestigationResult | None = None

    if args.file or args.directory:
        streams: list[Iterable[LogEvent]] = []
        targets: list[str] = []

        try:
            if args.file:
                targets.append(args.file)
                streams.append(stream_file(args.file, log_format=args.log_format))
            if args.directory:
                targets.append(args.directory)
                streams.append(stream_directory(args.directory, log_format=args.log_format))

            result = run_investigation(
                chain.from_iterable(streams),
                targets=targets,
                hunt_category=args.hunt,
                min_score=args.min_score,
                target_ip=args.ip,
            )
        except (FileNotFoundError, NotADirectoryError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        db.save_investigation(result)

        if args.export:
            exported = export_report(result, args.export, output_path=args.output)
            if not args.output:
                print(exported)
            else:
                print(render_banner(no_color=args.no_color))
                print(_render_console_summary(result, no_color=args.no_color))
                print(f"\nReport exported ({args.export.upper()}) -> {args.output}")
        else:
            print(render_banner(no_color=args.no_color))
            print(_render_console_summary(result, no_color=args.no_color))
    else:
        recent = db.list_investigations(limit=1)
        if recent:
            loaded = db.get_investigation(recent[0]["id"])
            if loaded is not None:
                result = db_record_to_investigation(loaded)
        print(render_banner(no_color=args.no_color))

    if args.web:
        print(f"\nLaunching Dark SOC Workbench on http://127.0.0.1:{args.web_port}/")
        launch_workbench(
            result,
            db_path=Path(args.db),
            host="127.0.0.1",
            port=args.web_port,
            open_browser=not args.no_browser,
            block=True,
        )

    return 0
