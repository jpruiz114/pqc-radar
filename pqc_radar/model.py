"""Data model shared by the scanner, rules, register and renderer."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")

# Migration phases, after the NIST-style plan used by phoenixshield/pqc-radar:
# inventory what is classical, protect long-lived secrets first, turn on hybrid
# key exchange, retire pure classical primitives, then keep watching.
PHASES = {
    "inventory": "Phase 1: inventory and classify",
    "protect_high_value": "Phase 2: protect long-lived / high-value secrets",
    "enable_hybrid": "Phase 3: enable hybrid key exchange",
    "disable_classical": "Phase 4: disable weak and pure classical primitives",
    "maintain": "Phase 5: maintain and monitor",
}

# Score weights. 100 = best. Quantum-vulnerable (QV) findings that are not
# already critical/high/medium cost 1.5 each at low, which reproduces the 88
# for 8 QV findings seen in the reference run. QV findings demoted to info
# (classical material that is only the fallback next to an accepted hybrid
# group) cost 0.5, so a host that has enabled hybrid is not charged as if it
# had not.
WEIGHTS = {"critical": 25.0, "high": 10.0, "medium": 5.0, "qv": 1.5, "qv_info": 0.5}


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    quantum_vulnerable: bool
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)
    phase: str = "inventory"
    action: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["phase_label"] = PHASES.get(self.phase, self.phase)
        return d


@dataclass
class HostResult:
    host: str
    port: int
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    tls: dict[str, Any] = field(default_factory=dict)

    @property
    def target(self) -> str:
        return f"{self.host}:{self.port}"

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    @property
    def qv_count(self) -> int:
        return sum(1 for f in self.findings if f.quantum_vulnerable)

    @property
    def score(self) -> int:
        penalty = (
            WEIGHTS["critical"] * self.count("critical")
            + WEIGHTS["high"] * self.count("high")
            + WEIGHTS["medium"] * self.count("medium")
            + WEIGHTS["qv"] * sum(1 for f in self.findings if f.quantum_vulnerable and f.severity == "low")
            + WEIGHTS["qv_info"] * sum(1 for f in self.findings if f.quantum_vulnerable and f.severity == "info")
        )
        return int(round(max(0.0, 100.0 - penalty)))

    def phase_counts(self) -> dict[str, int]:
        counts = {p: 0 for p in PHASES}
        for f in self.findings:
            counts[f.phase] = counts.get(f.phase, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "target": self.target,
            "score": self.score,
            "counts": {
                **{s: self.count(s) for s in SEVERITIES},
                "quantum_vulnerable": self.qv_count,
                "total": len(self.findings),
            },
            "phases": self.phase_counts(),
            "errors": self.errors,
            "tls": self.tls,
            "findings": [f.to_dict() for f in self.findings],
        }
