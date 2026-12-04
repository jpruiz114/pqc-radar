# pqc-radar

Post-quantum readiness scanner for TLS endpoints. Independent, TLS-only
reimplementation of the `scan-tls` slice of
[phoenixshield/pqc-radar](https://gitlab.com/phoenixshield/pqc-radar)
(MIT, by Ph0enix Shield), written from a screen recording before the
source was shared: one `scan-tls` command, a findings JSON, a readiness
score per host, and a local control register that is reconciled on every
run. The original covers far more (SSH, mail STARTTLS, LDAPS, VPN, local
certs, cloud KMS, CBOM/HTML exports); go there for the full tool.

It wraps [sslyze](https://github.com/nabla-c0d3/sslyze) 7 for the
handshakes (protocol versions, cipher suites, certificate chain,
supported groups including hybrid ML-KEM) and adds the rules, scoring,
register and terminal layout.

## Install

```sh
uv venv --python 3.14 && uv pip install -e .
# or: python3 -m venv .venv && .venv/bin/pip install -e .
```

## Usage

```sh
pqc-radar scan-tls www.oracle.com --port 443
pqc-radar scan-tls github.com cloudflare.com:443 --json out.json
pqc-radar scan-tls --targets-file hosts.txt --fail-on high
pqc-radar register                # open controls
pqc-radar register --all --host www.oracle.com
```

Flags for `scan-tls`:

| flag | default | meaning |
| --- | --- | --- |
| `--port` | 443 | default port for hosts without `:port` |
| `--json PATH` | `/tmp/tls-sum.json` | findings JSON, `''` to skip |
| `--registry PATH` | `~/.local/share/pqc-radar/registry.json` | control register (`PQC_RADAR_REGISTRY` env also works) |
| `--no-registry` | | do not reconcile the register |
| `--quiet` | | hide the per-finding table |
| `--timeout` | 10 | network timeout in seconds |
| `--fail-on critical|high` | | non-zero exit for CI |

## What it checks

Classical weaknesses (critical/high/medium): SSLv2/3, TLS 1.0/1.1, weak
suites, static RSA key exchange, small keys, SHA-1, untrusted chain,
hostname mismatch, expiry, compression, insecure renegotiation.

Browser policy: `cert.ca_key_p256` flags any CA certificate in the served
or verified chain (root, subordinate or cross-certificate, not the leaf)
whose key is ECDSA P-256. From 00:00 UTC on 2027-03-15, Chrome 164 and
later show a certificate error for such chains. Medium until that date,
high after it. The site's own P-256 leaf key is not in scope, matching the
announcement. Source: Chrome Root Program on the CCADB public list,
2026-12-03 ([post](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)); covered by
[The Hacker News](https://thehackernews.com/2026/12/google-chrome-to-distrust-p-256-ca-keys.html).

Quantum-vulnerable (QV) findings, severity low: TLS 1.2 offered, no
hybrid PQ group accepted, classical EC or FFDHE groups, classical leaf
key, classical leaf signature, classical intermediates, classical trust
anchor, and a classical leaf with a year or more left (or issued for
longer than 398 days). These describe where RSA/ECC/DH still sits in the
connection, which is what a harvest-now-decrypt-later migration plan
needs.

Context changes the severity of three of them, an idea taken from
[phoenixshield/pqc-radar](https://gitlab.com/phoenixshield/pqc-radar):

- When the host already accepts a hybrid ML-KEM group, the classical
  group and TLS 1.2 fallback findings drop to info and a positive
  `kex.pq_hybrid` finding records which group was accepted.
- TLS 1.2 static RSA key exchange is medium, not high, when forward-secret
  suites or TLS 1.3 are offered alongside it. Modern clients never pick
  it, so it is backlog rather than an emergency. It stays high when it is
  the only key exchange on offer.
- Each finding carries a migration phase (inventory, protect high-value,
  enable hybrid, disable classical, maintain) and a one-line next action.
  Both land in the JSON, the register and the `register` table.

## Score

`100 - 25*critical - 10*high - 5*medium - 1.5*QV(low) - 0.5*QV(info)`,
floored at 0. Eight QV-only low findings give 88, which matches the
reference run. QV findings demoted to info because a hybrid group is
accepted cost a third as much, so a host that has enabled hybrid key
exchange is not scored as if it had not.

## Register

Each `(target, check_id)` is a control. Findings seen this run are
upserted as `open`; open controls for a scanned target that were not seen
are `closed`. Targets that were unreachable are left untouched so a
network blip never closes anything.

## Sample output

See [docs/sample-scans-2026-12-04.md](docs/sample-scans-2026-12-04.md) for
a reference run against Oracle, Microsoft, Cloudflare and ActiveCampaign
with the full tables and notes on how the scores come out.

Only scan hosts you own or are authorised to assess.
