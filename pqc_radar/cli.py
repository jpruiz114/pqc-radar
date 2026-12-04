"""pqc-radar command line."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

from . import __version__
from . import registry as reg
from .model import PHASES
from .render import console, findings_table, footer, summary


def _parse_target(spec: str, default_port: int) -> tuple[str, int]:
    spec = spec.strip().removeprefix("https://").rstrip("/")
    if spec.count(":") == 1 and not spec.startswith("["):
        host, port = spec.rsplit(":", 1)
        return host, int(port)
    return spec, default_port


def cmd_scan_tls(args: argparse.Namespace) -> int:
    from .tls_scan import scan_hosts  # lazy: sslyze import is slow

    targets = [_parse_target(t, args.port) for t in args.hosts]
    if args.targets_file:
        for line in Path(args.targets_file).read_text().splitlines():
            if line.strip() and not line.startswith("#"):
                targets.append(_parse_target(line, args.port))
    if not targets:
        console.print("[red]no targets given[/]")
        return 2

    with console.status(f"scanning {len(targets)} host(s) over TLS..."):
        hosts = scan_hosts(targets, timeout=args.timeout)

    if not args.quiet:
        findings_table(hosts)
    summary(hosts)

    json_path = None
    if args.json:
        json_path = Path(args.json)
        payload = {
            "tool": "pqc-radar",
            "version": __version__,
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "modules": ["tls"],
            "summary": {
                "hosts": len(hosts),
                "findings": sum(len(h.findings) for h in hosts),
                "critical": sum(h.count("critical") for h in hosts),
                "high": sum(h.count("high") for h in hosts),
                "errors": sum(len(h.errors) for h in hosts),
            },
            "phases": {p: sum(h.phase_counts()[p] for h in hosts) for p in PHASES},
            "hosts": [h.to_dict() for h in hosts],
        }
        json_path.write_text(json.dumps(payload, indent=2))

    stats = None if args.no_registry else reg.reconcile(hosts, Path(args.registry))
    footer(json_path, stats)

    worst = max((h.count("critical") * 2 + min(h.count("high"), 1) for h in hosts), default=0)
    if args.fail_on == "critical" and any(h.count("critical") for h in hosts):
        return 1
    if args.fail_on == "high" and worst:
        return 1
    return 0


def cmd_register(args: argparse.Namespace) -> int:
    data = reg.load(Path(args.registry))
    rows = [c for c in data["controls"].values()
            if (args.host is None or c["target"].startswith(args.host))
            and (args.all or c["status"] == "open")]
    from rich.table import Table
    from rich import box
    t = Table(title=f"register ({args.registry})", box=box.SQUARE, title_justify="left")
    for col in ("Target", "Status", "Sev", "QV", "Phase", "Check", "First seen", "Last seen"):
        t.add_column(col)
    for c in sorted(rows, key=lambda c: (c["target"], c["status"], c["check_id"])):
        t.add_row(c["target"], c["status"], c["severity"], "x" if c["quantum_vulnerable"] else "",
                  c.get("phase", ""), c["check_id"], c["first_seen"][:10], c["last_seen"][:10])
    console.print(t)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pqc-radar", description="Post-quantum readiness scanner.")
    p.add_argument("--version", action="version", version=f"pqc-radar {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan-tls", help="scan one or more TLS endpoints")
    s.add_argument("hosts", nargs="*", help="host or host:port")
    s.add_argument("--port", type=int, default=443, help="default port (443)")
    s.add_argument("--targets-file", help="file with one host[:port] per line")
    s.add_argument("--timeout", type=float, default=10.0, help="network timeout in seconds")
    s.add_argument("--json", default="/tmp/tls-sum.json", help="write findings JSON here ('' to skip)")
    s.add_argument("--registry", default=str(reg.DEFAULT_PATH), help="control register path")
    s.add_argument("--no-registry", action="store_true", help="do not touch the register")
    s.add_argument("--quiet", action="store_true", help="hide the per-finding table")
    s.add_argument("--fail-on", choices=("critical", "high"), help="non-zero exit if findings at this level")
    s.set_defaults(func=cmd_scan_tls)

    r = sub.add_parser("register", help="list controls in the register")
    r.add_argument("--host", help="filter by target prefix")
    r.add_argument("--all", action="store_true", help="include closed controls")
    r.add_argument("--registry", default=str(reg.DEFAULT_PATH))
    r.set_defaults(func=cmd_register)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
