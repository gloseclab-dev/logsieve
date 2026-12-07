"""Allow running `python -m logsieve`."""

from __future__ import annotations

import sys

from logsieve.main import main

if __name__ == "__main__":
    sys.exit(main())
