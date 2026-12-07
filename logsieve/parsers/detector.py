"""Auto-detection of log formats from initial sample lines."""

from __future__ import annotations

import json
import re
from typing import Iterable

_WEB_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[^"]*"\s+\d{3}\s+(?:\d+|-)'
)
_COMBINED_WEB_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[^"]*"\s+\d{3}\s+(?:\d+|-)\s+"[^"]*"\s+"[^"]*"'
)
_AUTH_HINT_RE = re.compile(
    r"(?:sshd\[\d+\]:|sudo(?:\[\d+\])?:|Failed password|Accepted (?:password|publickey)|Invalid user|pam_unix\()",
    re.IGNORECASE,
)


def detect_format(sample_lines: Iterable[str]) -> str:
    """Detect log format from initial sample lines.

    Returns one of: ``'jsonl'``, ``'auth'``, ``'nginx'``, ``'apache'``.
    Falls back to ``'nginx'`` if no strong signal is present.
    """
    scores: dict[str, int] = {"jsonl": 0, "auth": 0, "nginx": 0, "apache": 0}
    inspected = 0

    for raw in sample_lines:
        line = raw.strip()
        if not line:
            continue
        inspected += 1
        if inspected > 25:
            break

        if line.startswith("{") and line.endswith("}"):
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    scores["jsonl"] += 3
                    continue
            except json.JSONDecodeError:
                pass

        if _AUTH_HINT_RE.search(line):
            scores["auth"] += 3
            continue

        if _COMBINED_WEB_RE.match(line):
            if "apache" in line.lower() and "nginx" not in line.lower():
                scores["apache"] += 2
            else:
                scores["nginx"] += 2
            continue

        if _WEB_ACCESS_RE.match(line):
            scores["apache"] += 2
            continue

    best_fmt = max(scores, key=lambda key: scores[key])
    if scores[best_fmt] == 0:
        return "nginx"
    return best_fmt
