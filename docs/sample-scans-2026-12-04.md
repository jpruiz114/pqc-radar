# Sample scan, 2026-12-04

Four public endpoints scanned in one run from a laptop with
`pqc-radar 0.1.0` (sslyze 7, Python 3.14), after the `cert.ca_key_p256`
rule was added. Verbatim terminal output is at the bottom. These are
reference runs for the rules and scoring, not an assessment of the
operators; all four hosts are well-run and the findings are the ordinary
state of the public web before the PQ migration.

## Summary

| Host | Score | High | Medium | QV | Leaf key / signature | Issuing CA (key) | Trust anchor |
| --- | --- | --- | --- | --- | --- | --- | --- |
| www.oracle.com:443 | 91 | 0 | 0 | 6 | ECDSA secp256r1 / ecdsa-with-SHA384 | DigiCert Global G3 TLS ECC SHA384 2020 CA1 (P-384) | DigiCert Global Root G3 (P-384) |
| www.microsoft.com:443 | 81 | 1 | 0 | 7 | RSA-2048 / sha384WithRSAEncryption | Microsoft TLS G2 RSA CA OCSP 04 (RSA-4096) | DigiCert Global Root G2 (RSA-2048) |
| www.cloudflare.com:443 | 76 | 1 | 1 | 7 | ECDSA secp256r1 / ecdsa-with-SHA256 | Google Trust Services WE1 (**P-256**) | GTS Root R4 (P-384) |
| www.activecampaign.com:443 | 81 | 1 | 0 | 7 | RSA-2048 / sha256WithRSAEncryption | GeoTrust EV RSA CA G2 (RSA-2048) | DigiCert Global Root G2 (RSA-2048) |

Observations:

- **None of the four accepted a hybrid ML-KEM group** on this run, so every
  host carries the full set of quantum-vulnerable (QV) findings for key
  exchange and certificate chain. Cloudflare publicly supports X25519MLKEM768
  on its edge, so the `kex.classical_ec_groups` result there is worth
  re-checking against sslyze's group probe before treating it as a gap in the
  endpoint rather than in the scanner.
- **Microsoft, Cloudflare and ActiveCampaign still offer TLS 1.2 static RSA
  key exchange** (`kex.tls12_rsa`, high). That is the one classical finding
  common to the three and the only thing separating Microsoft and
  ActiveCampaign from Oracle's score.
- **Cloudflare is the only host hit by `cert.ca_key_p256`.** Its chain runs
  through the Google Trust Services WE1 intermediate, a P-256 CA key. From
  00:00 UTC on 2027-03-15, Chrome 164 and later show a certificate error for
  any chain with a P-256 root, subordinate or cross-certificate; leaf keys
  are not affected. Primary source: Chrome Root Program on the CCADB public
  list, 2026-12-03 ([post](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)), which counts about 330 subordinate CA
  certificates and 3 roots on P-256 across 8 CA owners, roughly 25% of
  unexpired TLS certificates Chrome trusts. Coverage:
  [The Hacker News, 2026-12-04](https://thehackernews.com/2026/12/google-chrome-to-distrust-p-256-ca-keys.html), which uses WE1 as its example.
  The leaf expires 2027-02-14,
  before enforcement, so the renewal must not chain back to WE1. Google
  Trust Services now issues under GTS R1 (RSA) by default, so an automatic
  renewal will probably land on a compliant chain, but that should be
  verified rather than assumed. The medium finding costs 5 points: 81 to 76.
- **Oracle is the cleanest of the four**: ECDSA end to end on P-384 CAs, no
  RSA key-exchange suites, nothing but QV items.
- **www.activecampaign.com has the same profile as Microsoft**: RSA-2048 leaf
  under a DigiCert RSA intermediate chaining to DigiCert Global Root G2, plus
  static RSA suites on TLS 1.2. Dropping the `TLS_RSA_*` suites is the one
  change that would lift the score to 91. It is not affected by the Chrome
  P-256 change.
- `kex.tls12_rsa` is both high and QV, and the score charges it once as high.
  So Microsoft is `100 - 10 - 1.5*6 = 81`, not `79.5`. The QV column counts
  seven because it includes the high finding.
- `cert.no_ocsp_stapling` is info and not QV, and it does not move the score.
- `cert.ca_key_p256` is medium and not QV: the quantum angle of a classical CA
  key is already charged by `cert.intermediates_classical` and
  `cert.root_classical`; this finding is about browser policy.

## Register state after the run

All 29 findings were upserted as open controls. Nothing was closed because
every control seen in earlier single-host runs was seen again here.

## Raw output

```text
$ .venv/bin/pqc-radar scan-tls www.oracle.com www.microsoft.com www.cloudflare.com www.activecampaign.com --port 443
Findings
┌────────────────────────────┬────────┬────┬──────────────────────────────┬────────────────────────────────────────────┐
│ Host                       │ Sev    │ QV │ Check                        │ Title                                      │
├────────────────────────────┼────────┼────┼──────────────────────────────┼────────────────────────────────────────────┤
│ www.oracle.com:443         │ low    │ x  │ kex.tls12_classical          │ TLS 1.2 offered: classical (EC)DHE key     │
│                            │        │    │                              │ exchange only                              │
│ www.oracle.com:443         │ low    │ x  │ kex.classical_ec_groups      │ Classical elliptic-curve groups accepted   │
│ www.oracle.com:443         │ low    │ x  │ cert.leaf_key_classical      │ Leaf certificate uses classical key (ECDSA │
│                            │        │    │                              │ secp256r1)                                 │
│ www.oracle.com:443         │ low    │ x  │ cert.leaf_sig_classical      │ Leaf certificate signed with classical     │
│                            │        │    │                              │ algorithm (ecdsa-with-SHA384)              │
│ www.oracle.com:443         │ low    │ x  │ cert.intermediates_classical │ Intermediate CA keys are classical         │
│ www.oracle.com:443         │ low    │ x  │ cert.root_classical          │ Trust anchor is classical (ECDSA           │
│                            │        │    │                              │ secp384r1)                                 │
│ www.microsoft.com:443      │ high   │ x  │ kex.tls12_rsa                │ TLS 1.2 RSA key exchange (no forward       │
│                            │        │    │                              │ secrecy)                                   │
│ www.microsoft.com:443      │ low    │ x  │ kex.tls12_classical          │ TLS 1.2 offered: classical (EC)DHE key     │
│                            │        │    │                              │ exchange only                              │
│ www.microsoft.com:443      │ low    │ x  │ kex.classical_ec_groups      │ Classical elliptic-curve groups accepted   │
│ www.microsoft.com:443      │ low    │ x  │ cert.leaf_key_classical      │ Leaf certificate uses classical key        │
│                            │        │    │                              │ (RSA-2048)                                 │
│ www.microsoft.com:443      │ low    │ x  │ cert.leaf_sig_classical      │ Leaf certificate signed with classical     │
│                            │        │    │                              │ algorithm (sha384WithRSAEncryption)        │
│ www.microsoft.com:443      │ low    │ x  │ cert.intermediates_classical │ Intermediate CA keys are classical         │
│ www.microsoft.com:443      │ low    │ x  │ cert.root_classical          │ Trust anchor is classical (RSA-2048)       │
│ www.cloudflare.com:443     │ high   │ x  │ kex.tls12_rsa                │ TLS 1.2 RSA key exchange (no forward       │
│                            │        │    │                              │ secrecy)                                   │
│ www.cloudflare.com:443     │ medium │    │ cert.ca_key_p256             │ CA key uses ECDSA P-256 (intermediate);    │
│                            │        │    │                              │ Chrome distrusts from 2027-03-15 (101      │
│                            │        │    │                              │ days)                                      │
│ www.cloudflare.com:443     │ low    │ x  │ kex.tls12_classical          │ TLS 1.2 offered: classical (EC)DHE key     │
│                            │        │    │                              │ exchange only                              │
│ www.cloudflare.com:443     │ low    │ x  │ kex.classical_ec_groups      │ Classical elliptic-curve groups accepted   │
│ www.cloudflare.com:443     │ low    │ x  │ cert.leaf_key_classical      │ Leaf certificate uses classical key (ECDSA │
│                            │        │    │                              │ secp256r1)                                 │
│ www.cloudflare.com:443     │ low    │ x  │ cert.leaf_sig_classical      │ Leaf certificate signed with classical     │
│                            │        │    │                              │ algorithm (ecdsa-with-SHA256)              │
│ www.cloudflare.com:443     │ low    │ x  │ cert.intermediates_classical │ Intermediate CA keys are classical         │
│ www.cloudflare.com:443     │ low    │ x  │ cert.root_classical          │ Trust anchor is classical (ECDSA           │
│                            │        │    │                              │ secp384r1)                                 │
│ www.cloudflare.com:443     │ info   │    │ cert.no_ocsp_stapling        │ No OCSP stapling                           │
│ www.activecampaign.com:443 │ high   │ x  │ kex.tls12_rsa                │ TLS 1.2 RSA key exchange (no forward       │
│                            │        │    │                              │ secrecy)                                   │
│ www.activecampaign.com:443 │ low    │ x  │ kex.tls12_classical          │ TLS 1.2 offered: classical (EC)DHE key     │
│                            │        │    │                              │ exchange only                              │
│ www.activecampaign.com:443 │ low    │ x  │ kex.classical_ec_groups      │ Classical elliptic-curve groups accepted   │
│ www.activecampaign.com:443 │ low    │ x  │ cert.leaf_key_classical      │ Leaf certificate uses classical key        │
│                            │        │    │                              │ (RSA-2048)                                 │
│ www.activecampaign.com:443 │ low    │ x  │ cert.leaf_sig_classical      │ Leaf certificate signed with classical     │
│                            │        │    │                              │ algorithm (sha256WithRSAEncryption)        │
│ www.activecampaign.com:443 │ low    │ x  │ cert.intermediates_classical │ Intermediate CA keys are classical         │
│ www.activecampaign.com:443 │ low    │ x  │ cert.root_classical          │ Trust anchor is classical (RSA-2048)       │
└────────────────────────────┴────────┴────┴──────────────────────────────┴────────────────────────────────────────────┘
pqc-radar summary
┌──────────┬───────┐
│ Metric   │ Value │
├──────────┼───────┤
│ Modules  │ tls   │
│ Findings │ 29    │
│ Critical │ 0     │
│ High     │ 3     │
│ Errors   │ 0     │
└──────────┴───────┘
Per-host readiness (100 = best)
┌────────────────────────────┬───────┬──────┬──────┬────┐
│ Host                       │ Score │ Crit │ High │ QV │
├────────────────────────────┼───────┼──────┼──────┼────┤
│ www.oracle.com:443         │ 91    │ 0    │ 0    │ 6  │
│ www.microsoft.com:443      │ 81    │ 0    │ 1    │ 7  │
│ www.cloudflare.com:443     │ 76    │ 0    │ 1    │ 7  │
│ www.activecampaign.com:443 │ 81    │ 0    │ 1    │ 7  │
└────────────────────────────┴───────┴──────┴──────┴────┘
Scan detail
┌──────────────┬───────┐
│ Key          │ Value │
├──────────────┼───────┤
│ tls_hosts    │ 4     │
│ tls_findings │ 29    │
└──────────────┴───────┘
Findings JSON → /tmp/tls-sum.json
Reconcile on register: closed=0 kept_open=29
Registry: 29 controls upserted
```
