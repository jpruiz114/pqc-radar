# Sample scans, 2026-12-04

Four public endpoints scanned from a laptop with `pqc-radar 0.1.0`
(sslyze 7, Python 3.14). Verbatim terminal output is below the summary.
These are reference runs for the rules and scoring, not an assessment of
the operators; all four hosts are well-run and the findings are the
ordinary state of the public web before the PQ migration. The last
section re-runs the same hosts after the `cert.ca_key_p256` rule was added.

## Summary

| Host | Score | High | QV | Non-QV extra | Leaf key / signature | Trust anchor |
| --- | --- | --- | --- | --- | --- | --- |
| www.oracle.com:443 | 91 | 0 | 6 | none | ECDSA secp256r1 / ecdsa-with-SHA384 | ECDSA secp384r1 |
| www.microsoft.com:443 | 81 | 1 | 7 | none | RSA-2048 / sha384WithRSAEncryption | RSA-2048 |
| www.cloudflare.com:443 | 81 | 1 | 7 | `cert.no_ocsp_stapling` (info) | ECDSA secp256r1 / ecdsa-with-SHA256 | ECDSA secp384r1 |
| www.activecampaign.com:443 | 81 | 1 | 7 | none | RSA-2048 / sha256WithRSAEncryption | RSA-2048 |

Observations:

- **None of the four accepted a hybrid ML-KEM group** on this run, so every
  host carries the full set of quantum-vulnerable (QV) findings for key
  exchange and certificate chain. Cloudflare publicly supports X25519MLKEM768
  on its edge, so the `kex.classical_ec_groups` result there is worth
  re-checking against sslyze's group probe before treating it as a gap in the
  endpoint rather than in the scanner.
- **Microsoft, Cloudflare and ActiveCampaign still offer TLS 1.2 static RSA
  key exchange** (`kex.tls12_rsa`, high). That is the one classical finding
  in the set and the only thing separating them from Oracle's score.
- **Oracle is the cleanest of the four**: ECDSA end to end, no RSA
  key-exchange suites, nothing but QV items.
- **www.activecampaign.com has the same profile as Microsoft**: RSA-2048 leaf
  under a DigiCert RSA intermediate (GeoTrust EV RSA CA G2) chaining to
  DigiCert Global Root G2, plus static RSA suites on TLS 1.2. Dropping the
  `TLS_RSA_*` suites is the one change that would lift the score to 91.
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
| www.activecampaign.com | 7 | 0 |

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

### www.activecampaign.com

```text
$ .venv/bin/pqc-radar scan-tls www.activecampaign.com --port 443
Findings
┌────────────────────────────┬──────┬────┬──────────────────────────────┬───────────────────────────────────────────────┐
│ Host                       │ Sev  │ QV │ Check                        │ Title                                         │
├────────────────────────────┼──────┼────┼──────────────────────────────┼───────────────────────────────────────────────┤
│ www.activecampaign.com:443 │ high │ x  │ kex.tls12_rsa                │ TLS 1.2 RSA key exchange (no forward secrecy) │
│ www.activecampaign.com:443 │ low  │ x  │ kex.tls12_classical          │ TLS 1.2 offered: classical (EC)DHE key        │
│                            │      │    │                              │ exchange only                                 │
│ www.activecampaign.com:443 │ low  │ x  │ kex.classical_ec_groups      │ Classical elliptic-curve groups accepted      │
│ www.activecampaign.com:443 │ low  │ x  │ cert.leaf_key_classical      │ Leaf certificate uses classical key           │
│                            │      │    │                              │ (RSA-2048)                                    │
│ www.activecampaign.com:443 │ low  │ x  │ cert.leaf_sig_classical      │ Leaf certificate signed with classical        │
│                            │      │    │                              │ algorithm (sha256WithRSAEncryption)           │
│ www.activecampaign.com:443 │ low  │ x  │ cert.intermediates_classical │ Intermediate CA keys are classical            │
│ www.activecampaign.com:443 │ low  │ x  │ cert.root_classical          │ Trust anchor is classical (RSA-2048)          │
└────────────────────────────┴──────┴────┴──────────────────────────────┴───────────────────────────────────────────────┘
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
┌────────────────────────────┬───────┬──────┬──────┬────┐
│ Host                       │ Score │ Crit │ High │ QV │
├────────────────────────────┼───────┼──────┼──────┼────┤
│ www.activecampaign.com:443 │ 81    │ 0    │ 1    │ 7  │
└────────────────────────────┴───────┴──────┴──────┴────┘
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

## Re-run with `cert.ca_key_p256` (same day)

Chrome announced that from 2027-03-15 it will stop trusting chains that
contain a CA key on ECDSA P-256 (secp256r1), showing a full-page warning
([The Hacker News, 2026-12-04](https://thehackernews.com/2026/12/google-chrome-to-distrust-p-256-ca-keys.html)).
The leaf key is out of scope; only intermediates and roots count. The rule
walks the served chain plus every verified chain, is medium until the
enforcement date and high after it, and is not flagged QV because the
quantum angle is already charged by `cert.intermediates_classical` and
`cert.root_classical`.

All four hosts were rescanned with the rule in place (`--no-registry`).

| Host | Issuing CA | CA keys in chain | `cert.ca_key_p256` | Score before | Score after |
| --- | --- | --- | --- | --- | --- |
| www.oracle.com:443 | DigiCert Global G3 TLS ECC SHA384 2020 CA1 | P-384 intermediate, P-384 root | no | 91 | 91 |
| www.microsoft.com:443 | Microsoft TLS G2 RSA CA OCSP 04 | RSA-4096 intermediates, RSA-2048 root | no | 81 | 81 |
| www.cloudflare.com:443 | Google Trust Services WE1 | **P-256 intermediate**, P-384 root (GTS Root R4) | **yes, medium** | 81 | 76 |
| www.activecampaign.com:443 | GeoTrust EV RSA CA G2 | RSA-2048 intermediate, RSA-2048 root | no | 81 | 81 |

Cloudflare's WE1 intermediate is the exact example the article uses for a
chain that is fine today and breaks in Chrome on 2027-03-15. The leaf
expires 2027-02-14, before enforcement, so the finding also notes that the
renewal must not chain back to WE1. Google Trust Services now issues
under GTS R1 (RSA) by default, so an automatic renewal will probably land
on a compliant chain, but that should be verified rather than assumed.

### www.cloudflare.com, with the new rule

```text
$ .venv/bin/pqc-radar scan-tls www.cloudflare.com --port 443 --no-registry --json ''
Findings
┌────────────────────────┬────────┬────┬──────────────────────────────┬────────────────────────────────────────────────┐
│ Host                   │ Sev    │ QV │ Check                        │ Title                                          │
├────────────────────────┼────────┼────┼──────────────────────────────┼────────────────────────────────────────────────┤
│ www.cloudflare.com:443 │ high   │ x  │ kex.tls12_rsa                │ TLS 1.2 RSA key exchange (no forward secrecy)  │
│ www.cloudflare.com:443 │ medium │    │ cert.ca_key_p256             │ CA key uses ECDSA P-256 (intermediate); Chrome │
│                        │        │    │                              │ distrusts from 2027-03-15 (101 days)           │
│ www.cloudflare.com:443 │ low    │ x  │ kex.tls12_classical          │ TLS 1.2 offered: classical (EC)DHE key         │
│                        │        │    │                              │ exchange only                                  │
│ www.cloudflare.com:443 │ low    │ x  │ kex.classical_ec_groups      │ Classical elliptic-curve groups accepted       │
│ www.cloudflare.com:443 │ low    │ x  │ cert.leaf_key_classical      │ Leaf certificate uses classical key (ECDSA     │
│                        │        │    │                              │ secp256r1)                                     │
│ www.cloudflare.com:443 │ low    │ x  │ cert.leaf_sig_classical      │ Leaf certificate signed with classical         │
│                        │        │    │                              │ algorithm (ecdsa-with-SHA256)                  │
│ www.cloudflare.com:443 │ low    │ x  │ cert.intermediates_classical │ Intermediate CA keys are classical             │
│ www.cloudflare.com:443 │ low    │ x  │ cert.root_classical          │ Trust anchor is classical (ECDSA secp384r1)    │
│ www.cloudflare.com:443 │ info   │    │ cert.no_ocsp_stapling        │ No OCSP stapling                               │
└────────────────────────┴────────┴────┴──────────────────────────────┴────────────────────────────────────────────────┘
pqc-radar summary
┌──────────┬───────┐
│ Metric   │ Value │
├──────────┼───────┤
│ Modules  │ tls   │
│ Findings │ 9     │
│ Critical │ 0     │
│ High     │ 1     │
│ Errors   │ 0     │
└──────────┴───────┘
Per-host readiness (100 = best)
┌────────────────────────┬───────┬──────┬──────┬────┐
│ Host                   │ Score │ Crit │ High │ QV │
├────────────────────────┼───────┼──────┼──────┼────┤
│ www.cloudflare.com:443 │ 76    │ 0    │ 1    │ 7  │
└────────────────────────┴───────┴──────┴──────┴────┘
Scan detail
┌──────────────┬───────┐
│ Key          │ Value │
├──────────────┼───────┤
│ tls_hosts    │ 1     │
│ tls_findings │ 9     │
└──────────────┴───────┘
```
