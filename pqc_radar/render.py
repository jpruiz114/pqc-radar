"""Terminal output, laid out like the reference run."""

from __future__ import annotations

from rich import box
from rich.console import Console
from rich.table import Table

from .model import PHASES, HostResult
from .registry import ReconcileStats

console = Console(highlight=False)

SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}


def _table(title: str, *columns: str) -> Table:
    t = Table(title=title, title_style="italic", title_justify="left", box=box.SQUARE, show_lines=False)
    for c in columns:
        t.add_column(c, style="bold" if c in ("Metric", "Key", "Host") else None)
    return t


def findings_table(hosts: list[HostResult]) -> None:
    t = _table("Findings", "Host", "Sev", "QV", "Check", "Title")
    for hr in hosts:
        for f in sorted(hr.findings, key=lambda f: ("critical", "high", "medium", "low", "info").index(f.severity)):
            t.add_row(hr.target, f"[{SEV_STYLE[f.severity]}]{f.severity}[/]", "x" if f.quantum_vulnerable else "",
                      f.check_id, f.title)
        for e in hr.errors:
            t.add_row(hr.target, "[magenta]error[/]", "", "-", e)
    console.print(t)


def summary(hosts: list[HostResult]) -> None:
    findings = sum(len(h.findings) for h in hosts)
    t = _table("pqc-radar summary", "Metric", "Value")
    t.add_row("Modules", "tls")
    t.add_row("Findings", str(findings))
    t.add_row("Critical", str(sum(h.count("critical") for h in hosts)))
    t.add_row("High", str(sum(h.count("high") for h in hosts)))
    t.add_row("Errors", str(sum(len(h.errors) for h in hosts)))
    console.print(t)

    r = _table("Per-host readiness (100 = best)", "Host", "Score", "Crit", "High", "QV")
    for h in hosts:
        r.add_row(h.target, str(h.score), str(h.count("critical")), str(h.count("high")), str(h.qv_count))
    console.print(r)

    d = _table("Scan detail", "Key", "Value")
    d.add_row("tls_hosts", str(len(hosts)))
    d.add_row("tls_findings", str(findings))
    for phase in PHASES:
        n = sum(h.phase_counts()[phase] for h in hosts)
        if n:
            d.add_row(f"phase_{phase}", str(n))
    console.print(d)


def footer(json_path, stats: ReconcileStats | None) -> None:
    if json_path:
        console.print(f"Findings JSON → [magenta]{json_path}[/]")
    if stats:
        console.print(f"Reconcile on register: closed=[cyan]{stats.closed}[/] kept_open=[cyan]{stats.kept_open}[/]")
        console.print(f"Registry: [cyan]{stats.upserted}[/] controls upserted")
