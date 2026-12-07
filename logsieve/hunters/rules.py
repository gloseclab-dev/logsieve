"""Signature-based threat hunting rules with iterative URL decoding."""

from __future__ import annotations

from dataclasses import dataclass
import re
from urllib.parse import unquote_plus

from logsieve.hunters.mitre import get_mitre
from logsieve.models import Finding, LogEvent

HUNT_CATEGORIES = (
    "all",
    "sqli",
    "xss",
    "lfi",
    "rce",
    "bruteforce",
    "recon",
    "webshell",
)


@dataclass(frozen=True)
class DetectionRule:
    """Compiled signature detection rule."""

    rule_id: str
    title: str
    category: str
    severity: str
    score_weight: int
    mitre_id: str
    pattern: re.Pattern[str]
    description: str


def decode_payload(text: str, max_passes: int = 3) -> str:
    """Iteratively URL-decode text up to max_passes to uncover encoded indicators."""
    current = text
    for _ in range(max_passes):
        decoded = unquote_plus(current)
        if decoded == current:
            break
        current = decoded
    return current


RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="LSV-SQLI-001",
        title="SQL Injection Pattern",
        category="sqli",
        severity="high",
        score_weight=35,
        mitre_id="T1190",
        pattern=re.compile(
            r"(?:"
            r"\bunion\s+(?:all\s+)?select\b|"
            r"(?:['\"%27]\s*(?:or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)|"
            r"\b(?:sleep|benchmark)\s*\(|"
            r"\bwaitfor\s+delay\b|"
            r"\binformation_schema\b|"
            r"\b(?:extractvalue|updatexml)\s*\(|"
            r"(?:--|#|/\*)\s*$|"
            r"\bselect\b.{1,40}\bfrom\b.{1,40}\bwhere\b"
            r")",
            re.IGNORECASE,
        ),
        description="Detected SQL injection indicator in request parameters or payload.",
    ),
    DetectionRule(
        rule_id="LSV-XSS-001",
        title="Cross-Site Scripting (XSS) Pattern",
        category="xss",
        severity="medium",
        score_weight=25,
        mitre_id="T1190",
        pattern=re.compile(
            r"(?:"
            r"<\s*script\b|"
            r"</\s*script\s*>|"
            r"\bon(?:error|load|click|mouseover|focus)\s*=|"
            r"\bjavascript\s*:|"
            r"\bdocument\.cookie\b|"
            r"<\s*(?:svg|iframe|img)\b[^>]*\bon\w+\s*=|"
            r"\balert\s*\("
            r")",
            re.IGNORECASE,
        ),
        description="Detected reflected or stored XSS indicator in web request.",
    ),
    DetectionRule(
        rule_id="LSV-LFI-001",
        title="Path Traversal / Local File Inclusion",
        category="lfi",
        severity="high",
        score_weight=32,
        mitre_id="T1190",
        pattern=re.compile(
            r"(?:"
            r"(?:\.\./|\.\.\\){2,}|"
            r"/etc/(?:passwd|shadow|hosts|group|issue)|"
            r"(?:win\.ini|boot\.ini|system32/drivers/etc/hosts)|"
            r"\bphp://(?:filter|input)|"
            r"/proc/self/(?:environ|cmdline)"
            r")",
            re.IGNORECASE,
        ),
        description="Detected directory traversal or local file inclusion attempt.",
    ),
    DetectionRule(
        rule_id="LSV-RCE-001",
        title="Command Injection / RCE Pattern",
        category="rce",
        severity="critical",
        score_weight=45,
        mitre_id="T1059",
        pattern=re.compile(
            r"(?:"
            r"(?:;|\|\||&&|\|)\s*(?:id|whoami|uname|cat|ls|wget|curl|nc|bash|sh|python|perl)\b|"
            r"\$\([^)]{1,80}\)|"
            r"`[^`]{2,80}`|"
            r"\b(?:bash\s+-i|sh\s+-c|powershell\s+-(?:e|enc|encodedcommand|c))\b|"
            r"\b(?:system|exec|passthru|shell_exec)\s*\("
            r")",
            re.IGNORECASE,
        ),
        description="Detected OS command injection or remote code execution indicator.",
    ),
    DetectionRule(
        rule_id="LSV-RCE-002",
        title="Log4Shell / JNDI Lookup Attempt",
        category="rce",
        severity="critical",
        score_weight=48,
        mitre_id="T1190",
        pattern=re.compile(
            r"(?:"
            r"\$\{\s*(?:jndi|lower|upper|env|sys|ctx)\s*:|"
            r"\bjndi:(?:ldap|ldaps|rmi|dns|iiop)://"
            r")",
            re.IGNORECASE,
        ),
        description="Detected JNDI/Log4Shell lookup pattern in request or header.",
    ),
    DetectionRule(
        rule_id="LSV-WSH-001",
        title="Suspected WebShell Access",
        category="webshell",
        severity="critical",
        score_weight=45,
        mitre_id="T1505.003",
        pattern=re.compile(
            r"(?:"
            r"/(?:c99|r57|b374k|wso|alfa|webshell|cmd|shell|backdoor)\.(?:php|jsp|asp|aspx)\b|"
            r"\.(?:php|jsp|asp|aspx)\b[^#\n]*[?&](?:cmd|exec|command|shell)="
            r")",
            re.IGNORECASE,
        ),
        description="Detected access or command invocation targeting a suspected web shell.",
    ),
    DetectionRule(
        rule_id="LSV-REC-001",
        title="Sensitive File / Configuration Recon",
        category="recon",
        severity="medium",
        score_weight=20,
        mitre_id="T1595",
        pattern=re.compile(
            r"(?:"
            r"/\.env(?:\.[a-z0-9_-]+)?\b|"
            r"/\.git(?:/|$)|"
            r"/\.svn(?:/|$)|"
            r"/\.htaccess\b|"
            r"/\.aws/credentials\b|"
            r"/\.ssh/id_rsa\b|"
            r"/(?:wp-config\.php|config\.php\.bak|phpinfo\.php|server-status|actuator(?:/env|/heapdump)?)\b|"
            r"/(?:backup|dump|db)\.(?:sql|tar\.gz|zip|bak)\b"
            r")",
            re.IGNORECASE,
        ),
        description="Detected probing for sensitive configuration, VCS, or backup files.",
    ),
)


def _event_inspection_targets(event: LogEvent) -> list[str]:
    """Collect normalized raw and URL-decoded strings from an event."""
    parts: list[str] = []
    target = event.path
    if event.query:
        target = f"{event.path}?{event.query}"
    for candidate in (
        target,
        event.user_agent,
        event.referer,
        event.command,
        event.message,
    ):
        if not candidate:
            continue
        parts.append(candidate)
        decoded = decode_payload(candidate)
        if decoded != candidate:
            parts.append(decoded)
    return parts


def evaluate_event_rules(event: LogEvent) -> list[Finding]:
    """Evaluate signature and auth rules against a single normalized LogEvent."""
    findings: list[Finding] = []
    seen_rules: set[str] = set()
    targets = _event_inspection_targets(event)

    for rule in RULES:
        for text in targets:
            match = rule.pattern.search(text)
            if match and rule.rule_id not in seen_rules:
                seen_rules.add(rule.rule_id)
                mitre = get_mitre(rule.mitre_id)
                indicator = match.group(0)[:120]
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        category=rule.category,
                        severity=rule.severity,
                        score_weight=rule.score_weight,
                        mitre_id=mitre.technique_id,
                        mitre_tactic=mitre.tactic,
                        mitre_name=mitre.name,
                        src_ip=event.src_ip,
                        timestamp=event.timestamp,
                        source_file=event.source_file,
                        line_number=event.line_number,
                        indicator=indicator,
                        description=rule.description,
                        event=event,
                    )
                )
                break

    if event.event_type in ("ssh_failed", "ssh_invalid_user", "ssh_probe"):
        mitre = get_mitre("T1110")
        findings.append(
            Finding(
                rule_id="LSV-AUTH-001",
                title="SSH Authentication Failure",
                category="bruteforce",
                severity="low",
                score_weight=8,
                mitre_id=mitre.technique_id,
                mitre_tactic=mitre.tactic,
                mitre_name=mitre.name,
                src_ip=event.src_ip,
                timestamp=event.timestamp,
                source_file=event.source_file,
                line_number=event.line_number,
                indicator=f"{event.event_type}:{event.username or 'unknown'}",
                description=f"SSH failed/invalid login event for user '{event.username or 'unknown'}'.",
                event=event,
            )
        )
    elif event.event_type == "sudo" and event.command:
        cmd_lower = event.command.lower()
        if any(tok in cmd_lower for tok in ("/bin/sh", "/bin/bash", "shadow", "useradd", "chmod +s", "python")):
            mitre = get_mitre("T1059")
            findings.append(
                Finding(
                    rule_id="LSV-AUTH-002",
                    title="Privileged Sudo Shell / Sensitive Execution",
                    category="rce",
                    severity="medium",
                    score_weight=25,
                    mitre_id=mitre.technique_id,
                    mitre_tactic=mitre.tactic,
                    mitre_name=mitre.name,
                    src_ip=event.src_ip,
                    timestamp=event.timestamp,
                    source_file=event.source_file,
                    line_number=event.line_number,
                    indicator=event.command[:120],
                    description=f"User '{event.username}' invoked privileged sudo command.",
                    event=event,
                )
            )

    return findings
