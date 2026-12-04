# Sample scans, 2026-12-04

Three public endpoints scanned from a laptop with `pqc-radar 0.1.0`
(sslyze 7, Python 3.14). Verbatim terminal output is below the summary.
These are reference runs for the rules and scoring, not an assessment of
the operators; all three hosts are well-run and the findings are the
ordinary state of the public web before the PQ migration.

## Summary

| Host | Score | High | QV | Non-QV extra | Leaf key / signature | Trust anchor |
| --- | --- | --- | --- | --- | --- | --- |
| www.oracle.com:443 | 91 | 0 | 6 | none | ECDSA secp256r1 / ecdsa-with-SHA384 | ECDSA secp384r1 |
| www.microsoft.com:443 | 81 | 1 | 7 | none | RSA-2048 / sha384WithRSAEncryption | RSA-2048 |
| www.cloudflare.com:443 | 81 | 1 | 7 | `cert.no_ocsp_stapling` (info) | ECDSA secp256r1 / ecdsa-with-SHA256 | ECDSA secp384r1 |

Observations:

- **None of the three accepted a hybrid ML-KEM group** on this run, so every
  host carries the full set of quantum-vulnerable (QV) findings for key
  exchange and certificate chain. Cloudflare publicly supports X25519MLKEM768
  on its edge, so the `kex.classical_ec_groups` result there is worth
  re-checking against sslyze's group probe before treating it as a gap in the
  endpoint rather than in the scanner.
- **Microsoft and Cloudflare still offer TLS 1.2 static RSA key exchange**
  (`kex.tls12_rsa`, high). That is the one classical finding in the set and
  the only thing separating them from Oracle's score.
- **Oracle is the cleanest of the three**: ECDSA end to end, no RSA
  key-exchange suites, nothing but QV items.
- `kex.tls12_rsa` is both high and QV, and the score charges it once as high.
  So Microsoft is `100 - 10 - 1.5*6 = 81`, not `79.5`. The QV column counts
  seven because it includes the high finding.
- `cert.no_ocsp_stapling` is info and not QV, and it does not move the score
  (Cloudflare and Microsoft tie at 81 despite Cloudflare's extra finding).

## Register state after the three runs

Each run upserted its findings as open controls. Nothing was closed because
each run scanned a different target and the register only closes controls
for targets it actually reached.

| Run | Upserted | Closed |
| --- | --- | --- |
| www.oracle.com | 6 | 0 |
| www.microsoft.com | 7 | 0 |
| www.cloudflare.com | 8 | 0 |

## Raw output

### www.oracle.com

```text
$ .venv/bin/pqc-radar scan-tls www.oracle.com --port 443
Findings
┌────────────────────┬─────┬────┬──────────────────────────────┬────────────────────────────────────────────────────────┐
│ Host               │ Sev │ QV │ Check                        │ Title                                                  │
├────────────────────┼─────┼────┼──────────────────────────────┼────────────────────────────────────────────────────────┤
│ www.oracle.com:443 │ low │ x  │ kex.tls12_classical          │ TLS 1.2 offered: classical (EC)DHE key exchange only   │
│ www.oracle.com:443 │ low │ x  │ kex.classical_ec_groups      │ Classical elliptic-curve groups accepted               │
│ www.oracle.com:443 │ low │ x  │ cert.leaf_key_classical      │ Leaf certificate uses classical key (ECDSA secp256r1)  │
│ www.oracle.com:443 │ low │ x  │ cert.leaf_sig_classical      │ Leaf certificate signed with classical algorithm       │
│                    │     │    │                              │ (ecdsa-with-SHA384)                                    │
│ www.oracle.com:443 │ low │ x  │ cert.intermediates_classical │ Intermediate CA keys are classical                     │
│ www.oracle.com:443 │ low │ x  │ cert.root_classical          │ Trust anchor is classical (ECDSA secp384r1)            │
└────────────────────┴─────┴────┴──────────────────────────────┴────────────────────────────────────────────────────────┘
pqc-radar summary
┌──────────┬───────┐
│ Metric   │ Value │
├──────────┼───────┤
│ Modules  │ tls   │
│ Findings │ 6     │
│ Critical │ 0     │
│ High     │ 0     │
│ Errors   │ 0     │
└──────────┴───────┘
Per-host readiness (100 = best)
┌────────────────────┬───────┬──────┬──────┬────┐
│ Host               │ Score │ Crit │ High │ QV │
├────────────────────┼───────┼──────┼──────┼────┤
│ www.oracle.com:443 │ 91    │ 0    │ 0    │ 6  │
└────────────────────┴───────┴──────┴──────┴────┘
Scan detail
┌──────────────┬───────┐
│ Key          │ Value │
├──────────────┼───────┤
│ tls_hosts    │ 1     │
│ tls_findings │ 6     │
└──────────────┴───────┘
Findings JSON → /tmp/tls-sum.json
Reconcile on register: closed=0 kept_open=6
Registry: 6 controls upserted
```

### www.microsoft.com

```text
$ .venv/bin/pqc-radar scan-tls www.microsoft.com --port 443
Findings
┌───────────────────────┬──────┬────┬──────────────────────────────┬────────────────────────────────────────────────────┐
│ Host                  │ Sev  │ QV │ Check                        │ Title                                              │
├───────────────────────┼──────┼────┼──────────────────────────────┼────────────────────────────────────────────────────┤
│ www.microsoft.com:443 │ high │ x  │ kex.tls12_rsa                │ TLS 1.2 RSA key exchange (no forward secrecy)      │
│ www.microsoft.com:443 │ low  │ x  │ kex.tls12_classical          │ TLS 1.2 offered: classical (EC)DHE key exchange    │
│                       │      │    │                              │ only                                               │
│ www.microsoft.com:443 │ low  │ x  │ kex.classical_ec_groups      │ Classical elliptic-curve groups accepted           │
│ www.microsoft.com:443 │ low  │ x  │ cert.leaf_key_classical      │ Leaf certificate uses classical key (RSA-2048)     │
│ www.microsoft.com:443 │ low  │ x  │ cert.leaf_sig_classical      │ Leaf certificate signed with classical algorithm   │
│                       │      │    │                              │ (sha384WithRSAEncryption)                          │
│ www.microsoft.com:443 │ low  │ x  │ cert.intermediates_classical │ Intermediate CA keys are classical                 │
│ www.microsoft.com:443 │ low  │ x  │ cert.root_classical          │ Trust anchor is classical (RSA-2048)               │
└───────────────────────┴──────┴────┴──────────────────────────────┴────────────────────────────────────────────────────┘
pqc-radar summary
┌──────────┬───────┐
│ Metric   │ Value │
├──────────┼───────┤
│ Modules  │ tls   │
│ Findings │ 7     │
│ Critical │ 0     │
│ High     │ 1     │
│ Errors   │ 0     │
└──────────┴───────┘
Per-host readiness (100 = best)
┌───────────────────────┬───────┬──────┬──────┬────┐
│ Host                  │ Score │ Crit │ High │ QV │
├───────────────────────┼───────┼──────┼──────┼────┤
│ www.microsoft.com:443 │ 81    │ 0    │ 1    │ 7  │
└───────────────────────┴───────┴──────┴──────┴────┘
Scan detail
┌──────────────┬───────┐
│ Key          │ Value │
├──────────────┼───────┤
│ tls_hosts    │ 1     │
│ tls_findings │ 7     │
└──────────────┴───────┘
Findings JSON → /tmp/tls-sum.json
Reconcile on register: closed=0 kept_open=7
Registry: 7 controls upserted
```

### www.cloudflare.com

```text
$ .venv/bin/pqc-radar scan-tls www.cloudflare.com --port 443
Findings
┌────────────────────────┬──────┬────┬──────────────────────────────┬───────────────────────────────────────────────────┐
│ Host                   │ Sev  │ QV │ Check                        │ Title                                             │
├────────────────────────┼──────┼────┼──────────────────────────────┼───────────────────────────────────────────────────┤
│ www.cloudflare.com:443 │ high │ x  │ kex.tls12_rsa                │ TLS 1.2 RSA key exchange (no forward secrecy)     │
│ www.cloudflare.com:443 │ low  │ x  │ kex.tls12_classical          │ TLS 1.2 offered: classical (EC)DHE key exchange   │
│                        │      │    │                              │ only                                              │
│ www.cloudflare.com:443 │ low  │ x  │ kex.classical_ec_groups      │ Classical elliptic-curve groups accepted          │
│ www.cloudflare.com:443 │ low  │ x  │ cert.leaf_key_classical      │ Leaf certificate uses classical key (ECDSA        │
│                        │      │    │                              │ secp256r1)                                        │
│ www.cloudflare.com:443 │ low  │ x  │ cert.leaf_sig_classical      │ Leaf certificate signed with classical algorithm  │
│                        │      │    │                              │ (ecdsa-with-SHA256)                               │
│ www.cloudflare.com:443 │ low  │ x  │ cert.intermediates_classical │ Intermediate CA keys are classical                │
│ www.cloudflare.com:443 │ low  │ x  │ cert.root_classical          │ Trust anchor is classical (ECDSA secp384r1)       │
│ www.cloudflare.com:443 │ info │    │ cert.no_ocsp_stapling        │ No OCSP stapling                                  │
└────────────────────────┴──────┴────┴──────────────────────────────┴───────────────────────────────────────────────────┘
pqc-radar summary
┌──────────┬───────┐
│ Metric   │ Value │
├──────────┼───────┤
│ Modules  │ tls   │
│ Findings │ 8     │
│ Critical │ 0     │
│ High     │ 1     │
│ Errors   │ 0     │
└──────────┴───────┘
Per-host readiness (100 = best)
┌────────────────────────┬───────┬──────┬──────┬────┐
│ Host                   │ Score │ Crit │ High │ QV │
├────────────────────────┼───────┼──────┼──────┼────┤
│ www.cloudflare.com:443 │ 81    │ 0    │ 1    │ 7  │
└────────────────────────┴───────┴──────┴──────┴────┘
Scan detail
┌──────────────┬───────┐
│ Key          │ Value │
├──────────────┼───────┤
│ tls_hosts    │ 1     │
│ tls_findings │ 8     │
└──────────────┴───────┘
Findings JSON → /tmp/tls-sum.json
Reconcile on register: closed=0 kept_open=8
Registry: 8 controls upserted
```
