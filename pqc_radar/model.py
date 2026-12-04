"""Data model shared by the scanner, rules, register and renderer."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")

# Score weights. 100 = best. Quantum-vulnerable (QV) findings that are not
# already critical/high/medium cost 1.5 each, which reproduces the 88 for
# 8 QV findings seen in the reference run.
WEIGHTS = {"critical": 25.0, "high": 10.0, "medium": 5.0, "qv": 1.5}


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    quantum_vulnerable: bool
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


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
            + WEIGHTS["qv"]
            * sum(
                1
                for f in self.findings
                if f.quantum_vulnerable and f.severity in ("low", "info")
            )
        )
        return int(round(max(0.0, 100.0 - penalty)))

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
            "errors": self.errors,
            "tls": self.tls,
            "findings": [f.to_dict() for f in self.findings],
        }
