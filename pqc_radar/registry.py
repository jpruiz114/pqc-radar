"""Local control register: one record per (target, check_id), reconciled on every run.

A finding seen this run is upserted as an open control. A control that was
open for a scanned target and was not seen this run is closed. Targets not in
this run are left untouched.
"""

from __future__ import annotations

import datetime as dt
import json
import os
from dataclasses import dataclass
from pathlib import Path

from .model import HostResult

DEFAULT_PATH = Path(
    os.environ.get("PQC_RADAR_REGISTRY")
    or Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "pqc-radar" / "registry.json"
)


@dataclass
class ReconcileStats:
    upserted: int = 0
    new: int = 0
    kept_open: int = 0
    closed: int = 0


def load(path: Path = DEFAULT_PATH) -> dict:
    if path.exists():
        return json.loads(path.read_text())
    return {"version": 1, "controls": {}}


def save(reg: dict, path: Path = DEFAULT_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(reg, indent=2, sort_keys=True))
    tmp.replace(path)


def reconcile(hosts: list[HostResult], path: Path = DEFAULT_PATH) -> ReconcileStats:
    reg = load(path)
    controls: dict = reg["controls"]
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    stats = ReconcileStats()

    for hr in hosts:
        if hr.errors and not hr.findings:
            # Unreachable host: do not close its controls on a failed scan.
            continue
        seen = set()
        for f in hr.findings:
            key = f"{hr.target}|{f.check_id}"
            seen.add(key)
            prev = controls.get(key)
            if prev is None or prev.get("status") != "open":
                stats.new += 1
            controls[key] = {
                "target": hr.target,
                "check_id": f.check_id,
                "title": f.title,
                "severity": f.severity,
                "quantum_vulnerable": f.quantum_vulnerable,
                "phase": f.phase,
                "action": f.action,
                "status": "open",
                "first_seen": (prev or {}).get("first_seen", now) if prev and prev.get("status") == "open" else now,
                "last_seen": now,
                "closed_at": None,
            }
            stats.upserted += 1
            stats.kept_open += 1
        for key, c in controls.items():
            if c["target"] == hr.target and c["status"] == "open" and key not in seen:
                c["status"] = "closed"
                c["closed_at"] = now
                stats.closed += 1

    reg["updated_at"] = now
    save(reg, path)
    return stats
