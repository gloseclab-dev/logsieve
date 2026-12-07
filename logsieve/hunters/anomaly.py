"""Behavioral anomaly & burst detection across chronological event streams."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta
import re

from logsieve.hunters.mitre import get_mitre
from logsieve.models import Finding, LogEvent

_SCANNER_UA_PATTERNS: tuple[tuple[str, re.Pattern[str], str, int], ...] = (
    ("sqlmap", re.compile(r"\bsqlmap\b", re.IGNORECASE), "high", 35),
    ("nikto", re.compile(r"\bnikto\b", re.IGNORECASE), "high", 30),
    ("ffuf", re.compile(r"\bffuf\b", re.IGNORECASE), "high", 30),
    ("masscan", re.compile(r"\bmasscan\b", re.IGNORECASE), "high", 30),
    ("nuclei", re.compile(r"\bnuclei\b", re.IGNORECASE), "high", 30),
    ("gobuster", re.compile(r"\bgobuster\b", re.IGNORECASE), "medium", 25),
    ("hydra", re.compile(r"\bhydra\b", re.IGNORECASE), "high", 35),
    ("nmap", re.compile(r"\bnmap\b", re.IGNORECASE), "medium", 25),
    ("curl", re.compile(r"\bcurl/", re.IGNORECASE), "low", 10),
)

_LOGIN_PATH_RE = re.compile(r"/(?:wp-login\.php|login|signin|auth|admin/login|xmlrpc\.php)\b", re.IGNORECASE)


class AnomalyDetector:
    """Tracks per-IP temporal windows to detect bursts, spikes, and scanner UAs."""

    def __init__(
        self,
        *,
        window_seconds: int = 60,
        scan_burst_threshold: int = 8,
        error_5xx_threshold: int = 5,
        ssh_bruteforce_threshold: int = 5,
        web_bruteforce_threshold: int = 5,
    ) -> None:
        self.window = timedelta(seconds=window_seconds)
        self.scan_burst_threshold = scan_burst_threshold
        self.error_5xx_threshold = error_5xx_threshold
        self.ssh_bruteforce_threshold = ssh_bruteforce_threshold
        self.web_bruteforce_threshold = web_bruteforce_threshold

        self._scan_times: dict[str, deque[datetime]] = defaultdict(deque)
        self._5xx_times: dict[str, deque[datetime]] = defaultdict(deque)
        self._ssh_fail_times: dict[str, deque[datetime]] = defaultdict(deque)
        self._web_fail_times: dict[str, deque[datetime]] = defaultdict(deque)
        self._ssh_failed_seen: set[str] = set()
        self._alerted_keys: set[tuple[str, str]] = set()
        self._scanner_ua_alerted: set[tuple[str, str]] = set()

    def _prune(self, queue: deque[datetime], now: datetime) -> None:
        cutoff = now - self.window
        while queue and queue[0] < cutoff:
            queue.popleft()

    def process(self, event: LogEvent) -> list[Finding]:
        """Process a chronological LogEvent and emit any triggered anomaly findings."""
        findings: list[Finding] = []
        ip = event.src_ip
        now = event.timestamp

        # 1. Automated scanner / offensive tool User-Agent detection
        if event.user_agent:
            for tool_name, pattern, severity, weight in _SCANNER_UA_PATTERNS:
                if pattern.search(event.user_agent):
                    key = (ip, tool_name)
                    if key not in self._scanner_ua_alerted:
                        self._scanner_ua_alerted.add(key)
                        mitre = get_mitre("T1595")
                        findings.append(
                            Finding(
                                rule_id="LSV-ANOM-UA",
                                title=f"Automated Tool User-Agent ({tool_name})",
                                category="recon",
                                severity=severity,
                                score_weight=weight,
                                mitre_id=mitre.technique_id,
                                mitre_tactic=mitre.tactic,
                                mitre_name=mitre.name,
                                src_ip=ip,
                                timestamp=now,
                                source_file=event.source_file,
                                line_number=event.line_number,
                                indicator=event.user_agent[:120],
                                description=f"Observed automated scanner/CLI User-Agent '{tool_name}'.",
                                event=event,
                            )
                        )
                    break

        # 2. High-rate 401/403/404 scanning burst
        if event.status in (401, 403, 404):
            q = self._scan_times[ip]
            q.append(now)
            self._prune(q, now)
            if len(q) >= self.scan_burst_threshold and (ip, "scan_burst") not in self._alerted_keys:
                self._alerted_keys.add((ip, "scan_burst"))
                mitre = get_mitre("T1595")
                findings.append(
                    Finding(
                        rule_id="LSV-ANOM-SCAN",
                        title="High-Rate 401/403/404 Scanning Burst",
                        category="recon",
                        severity="high",
                        score_weight=28,
                        mitre_id=mitre.technique_id,
                        mitre_tactic=mitre.tactic,
                        mitre_name=mitre.name,
                        src_ip=ip,
                        timestamp=now,
                        source_file=event.source_file,
                        line_number=event.line_number,
                        indicator=f"{len(q)} x {event.status} in {int(self.window.total_seconds())}s",
                        description=f"Source IP generated {len(q)} 401/403/404 responses within {int(self.window.total_seconds())}s.",
                        event=event,
                    )
                )

        # 3. 500/5xx error spike triggered by single IP
        if 500 <= event.status < 600:
            q5 = self._5xx_times[ip]
            q5.append(now)
            self._prune(q5, now)
            if len(q5) >= self.error_5xx_threshold and (ip, "5xx_spike") not in self._alerted_keys:
                self._alerted_keys.add((ip, "5xx_spike"))
                mitre = get_mitre("T1190")
                findings.append(
                    Finding(
                        rule_id="LSV-ANOM-5XX",
                        title="HTTP 5xx Server Error Spike",
                        category="rce",
                        severity="high",
                        score_weight=25,
                        mitre_id=mitre.technique_id,
                        mitre_tactic=mitre.tactic,
                        mitre_name=mitre.name,
                        src_ip=ip,
                        timestamp=now,
                        source_file=event.source_file,
                        line_number=event.line_number,
                        indicator=f"{len(q5)} x 5xx errors in {int(self.window.total_seconds())}s",
                        description=f"Single IP triggered {len(q5)} HTTP 5xx server errors within {int(self.window.total_seconds())}s.",
                        event=event,
                    )
                )

        # 4. Web login brute-force burst
        if event.log_format in ("nginx", "apache", "jsonl") and (
            event.status in (401, 403) or (event.method == "POST" and _LOGIN_PATH_RE.search(event.path))
        ):
            qw = self._web_fail_times[ip]
            qw.append(now)
            self._prune(qw, now)
            if len(qw) >= self.web_bruteforce_threshold and (ip, "web_bf") not in self._alerted_keys:
                self._alerted_keys.add((ip, "web_bf"))
                mitre = get_mitre("T1110")
                findings.append(
                    Finding(
                        rule_id="LSV-ANOM-WBF",
                        title="Web Authentication Brute-Force Burst",
                        category="bruteforce",
                        severity="high",
                        score_weight=32,
                        mitre_id=mitre.technique_id,
                        mitre_tactic=mitre.tactic,
                        mitre_name=mitre.name,
                        src_ip=ip,
                        timestamp=now,
                        source_file=event.source_file,
                        line_number=event.line_number,
                        indicator=f"{len(qw)} auth attempts on {event.path}",
                        description=f"Detected {len(qw)} rapid authentication/login attempts from {ip}.",
                        event=event,
                    )
                )

        # 5. SSH brute-force burst & post-failure successful login
        if event.event_type in ("ssh_failed", "ssh_invalid_user"):
            self._ssh_failed_seen.add(ip)
            qs = self._ssh_fail_times[ip]
            qs.append(now)
            self._prune(qs, now)
            if len(qs) >= self.ssh_bruteforce_threshold and (ip, "ssh_bf") not in self._alerted_keys:
                self._alerted_keys.add((ip, "ssh_bf"))
                mitre = get_mitre("T1110")
                findings.append(
                    Finding(
                        rule_id="LSV-ANOM-SSH",
                        title="SSH Brute-Force Burst",
                        category="bruteforce",
                        severity="high",
                        score_weight=35,
                        mitre_id=mitre.technique_id,
                        mitre_tactic=mitre.tactic,
                        mitre_name=mitre.name,
                        src_ip=ip,
                        timestamp=now,
                        source_file=event.source_file,
                        line_number=event.line_number,
                        indicator=f"{len(qs)} failed SSH logins in {int(self.window.total_seconds())}s",
                        description=f"Source IP performed {len(qs)} failed SSH login attempts within {int(self.window.total_seconds())}s.",
                        event=event,
                    )
                )
        elif event.event_type == "ssh_accepted" and ip in self._ssh_failed_seen:
            if (ip, "ssh_success_after_fail") not in self._alerted_keys:
                self._alerted_keys.add((ip, "ssh_success_after_fail"))
                mitre = get_mitre("T1110")
                findings.append(
                    Finding(
                        rule_id="LSV-ANOM-SSHSUC",
                        title="Successful SSH Login Following Brute-Force Failures",
                        category="bruteforce",
                        severity="critical",
                        score_weight=45,
                        mitre_id=mitre.technique_id,
                        mitre_tactic=mitre.tactic,
                        mitre_name=mitre.name,
                        src_ip=ip,
                        timestamp=now,
                        source_file=event.source_file,
                        line_number=event.line_number,
                        indicator=f"Accepted {event.username} after prior failures",
                        description=f"SSH login succeeded for '{event.username}' from {ip} after prior failed attempts.",
                        event=event,
                    )
                )

        return findings
