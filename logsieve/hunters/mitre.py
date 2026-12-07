"""MITRE ATT&CK technique definitions used by LogSieve detectors."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MitreTechnique:
    """MITRE ATT&CK technique metadata."""

    technique_id: str
    name: str
    tactic: str


MITRE_TECHNIQUES: dict[str, MitreTechnique] = {
    "T1190": MitreTechnique(
        technique_id="T1190",
        name="Exploit Public-Facing Application",
        tactic="Initial Access",
    ),
    "T1110": MitreTechnique(
        technique_id="T1110",
        name="Brute Force",
        tactic="Credential Access",
    ),
    "T1059": MitreTechnique(
        technique_id="T1059",
        name="Command and Scripting Interpreter",
        tactic="Execution",
    ),
    "T1505.003": MitreTechnique(
        technique_id="T1505.003",
        name="Server Software Component: Web Shell",
        tactic="Persistence",
    ),
    "T1595": MitreTechnique(
        technique_id="T1595",
        name="Active Scanning",
        tactic="Reconnaissance",
    ),
}


def get_mitre(technique_id: str) -> MitreTechnique:
    """Return MITRE metadata for a technique ID, with a safe fallback."""
    return MITRE_TECHNIQUES.get(
        technique_id,
        MitreTechnique(
            technique_id=technique_id,
            name="Suspicious Activity",
            tactic="Discovery",
        ),
    )
