"""Module entrypoint for `logsieve` console script and `python -m logsieve`."""

from __future__ import annotations

import sys

from logsieve.cli import run_cli


def main(argv: list[str] | None = None) -> int:
    """Console entry point."""
    return run_cli(argv)


if __name__ == "__main__":
    sys.exit(main())
