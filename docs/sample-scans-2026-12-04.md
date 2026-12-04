# Sample scan, 2026-12-04

Four public endpoints scanned in one run from a laptop with
`pqc-radar 0.2.0` (sslyze 7, Python 3.14). Verbatim terminal output is at
the bottom. These are reference runs for the rules and scoring, not an
assessment of the operators; all four hosts are well-run and the findings
are the ordinary state of the public web before the PQ migration.

Version 0.2.0 borrows three scoring ideas from
[phoenixshield/pqc-radar](https://gitlab.com/phoenixshield/pqc-radar):
classical key-exchange findings drop to info when a hybrid group is
accepted, static RSA is medium rather than high when forward-secret suites
are offered alongside it, and each finding carries a migration phase and a
next action. That is why the scores below are higher than in the 0.1.0
runs (91, 81, 76, 81).

## Summary

| Host | Score | Medium | QV | Hybrid group | Leaf key / signature | Issuing CA (key) | Trust anchor |
| --- | --- | --- | --- | --- | --- | --- | --- |
| www.oracle.com:443 | 93 | 0 | 6 | X25519MLKEM768 | ECDSA secp256r1 / ecdsa-with-SHA384 | DigiCert Global G3 TLS ECC SHA384 2020 CA1 (P-384) | DigiCert Global Root G3 (P-384) |
| www.microsoft.com:443 | 88 | 1 | 7 | X25519MLKEM768 | RSA-2048 / sha384WithRSAEncryption | Microsoft TLS G2 RSA CA OCSP 04 (RSA-4096) | DigiCert Global Root G2 (RSA-2048) |
| www.cloudflare.com:443 | 83 | 2 | 7 | X25519MLKEM768 | ECDSA secp256r1 / ecdsa-with-SHA256 | Google Trust Services WE1 (**P-256**) | GTS Root R4 (P-384) |
| www.activecampaign.com:443 | 88 | 1 | 7 | X25519MLKEM768 | RSA-2048 / sha256WithRSAEncryption | GeoTrust EV RSA CA G2 (RSA-2048) | DigiCert Global Root G2 (RSA-2048) |

Observations:

- **All four accept a hybrid ML-KEM group** (`kex.pq_hybrid`, X25519MLKEM768),
  so TLS 1.3 sessions with modern browsers are already protected against
  harvest-now-decrypt-later. The 0.1.0 page said the opposite; that was a
  misreading of the old output, which only printed a finding when hybrid
  was *missing*. The positive finding now makes it explicit.
- Because hybrid is accepted, the classical fallback findings
  (`kex.tls12_classical`, `kex.classical_ec_groups`) are info and cost 0.5
  each instead of 1.5. They still count in the QV column because the
  material is still classical.
- **Microsoft, Cloudflare and ActiveCampaign still offer TLS 1.2 static RSA
  key exchange** (`kex.tls12_rsa`). It is medium here because ECDHE and
  TLS 1.3 are offered alongside, so no modern client ever picks it. Removing
  the `TLS_RSA_*` suites is the one change that lifts each of them to 93.
- **Cloudflare is the only host hit by `cert.ca_key_p256`.** Its chain runs
  through the Google Trust Services WE1 intermediate, a P-256 CA key. From
  00:00 UTC on 2027-03-15, Chrome 164 and later show a certificate error for
  any chain with a P-256 root, subordinate or cross-certificate; leaf keys
  are not affected. Primary source: Chrome Root Program on the CCADB public
  list, 2026-12-03 ([post](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)),
  which counts about 330 subordinate CA certificates and 3 roots on P-256
  across 8 CA owners, roughly 25% of unexpired TLS certificates Chrome
  trusts. Coverage: [The Hacker News, 2026-12-04](https://thehackernews.com/2026/12/google-chrome-to-distrust-p-256-ca-keys.html),
  which uses WE1 as its example. The leaf expires 2027-02-14, before
  enforcement, so the action on the finding is to make sure the renewal
  does not chain back to WE1.
- **Oracle is the cleanest of the four**: ECDSA end to end on P-384 CAs, no
  RSA key-exchange suites, hybrid accepted, nothing but inventory items.
- **www.activecampaign.com has the same profile as Microsoft**: RSA-2048 leaf
  under a DigiCert RSA intermediate chaining to DigiCert Global Root G2, plus
  static RSA suites on TLS 1.2. Not affected by the Chrome P-256 change.
- No host triggered `cert.long_lived_classical`: every leaf has under a year
  left and was issued for 398 days or less.
- Phase counts across the run: 16 inventory, 8 enable hybrid, 3 disable
  classical (the static RSA suites), 6 maintain (the hybrid confirmations,
  the P-256 CA key, the missing OCSP staple).

## Score arithmetic

`100 - 25*critical - 10*high - 5*medium - 1.5*QV(low) - 0.5*QV(info)`.
Microsoft: `100 - 5 - 1.5*4 - 0.5*2 = 88`. Cloudflare adds a second medium
for the P-256 CA key: `83`. Oracle has no medium: `93`. `kex.tls12_rsa` is
both medium and QV and is charged once, as medium. `kex.pq_hybrid` and
`cert.no_ocsp_stapling` are info and not QV, so they cost nothing.

## Register state after the run

All 33 findings were upserted as open controls, now with a phase and an
action each. Nothing was closed: the four `kex.pq_hybrid` controls are new,
and every control from earlier runs was seen again (the static RSA and
fallback controls kept their ids and only changed severity).

## Raw output

```text
$ .venv/bin/pqc-radar scan-tls www.oracle.com www.microsoft.com www.cloudflare.com www.activecampaign.com --port 443
Findings
┌────────────────────────────┬────────┬────┬──────────────────────────────┬────────────────────────────────────────────┐
│ Host                       │ Sev    │ QV │ Check                        │ Title                                      │
├────────────────────────────┼────────┼────┼──────────────────────────────┼────────────────────────────────────────────┤
│ www.oracle.com:443         │ low    │ x  │ cert.leaf_key_classical      │ Leaf certificate uses classical key (ECDSA │
│                            │        │    │                              │ secp256r1)                                 │
│ www.oracle.com:443         │ low    │ x  │ cert.leaf_sig_classical      │ Leaf certificate signed with classical     │
│                            │        │    │                              │ algorithm (ecdsa-with-SHA384)              │
│ www.oracle.com:443         │ low    │ x  │ cert.intermediates_classical │ Intermediate CA keys are classical         │
│ www.oracle.com:443         │ low    │ x  │ cert.root_classical          │ Trust anchor is classical (ECDSA           │
│                            │        │    │                              │ secp384r1)                                 │
│ www.oracle.com:443         │ info   │ x  │ kex.tls12_classical          │ TLS 1.2 offered: classical fallback next   │
│                            │        │    │                              │ to hybrid TLS 1.3                          │
│ www.oracle.com:443         │ info   │    │ kex.pq_hybrid                │ Hybrid post-quantum key exchange accepted  │
│                            │        │    │                              │ (X25519MLKEM768)                           │
│ www.oracle.com:443         │ info   │ x  │ kex.classical_ec_groups      │ Classical elliptic-curve groups accepted   │
│                            │        │    │                              │ as fallback                                │
│ www.microsoft.com:443      │ medium │ x  │ kex.tls12_rsa                │ TLS 1.2 RSA key exchange offered alongside │
│                            │        │    │                              │ forward-secret suites                      │
│ www.microsoft.com:443      │ low    │ x  │ cert.leaf_key_classical      │ Leaf certificate uses classical key        │
│                            │        │    │                              │ (RSA-2048)                                 │
│ www.microsoft.com:443      │ low    │ x  │ cert.leaf_sig_classical      │ Leaf certificate signed with classical     │
│                            │        │    │                              │ algorithm (sha384WithRSAEncryption)        │
│ www.microsoft.com:443      │ low    │ x  │ cert.intermediates_classical │ Intermediate CA keys are classical         │
│ www.microsoft.com:443      │ low    │ x  │ cert.root_classical          │ Trust anchor is classical (RSA-2048)       │
│ www.microsoft.com:443      │ info   │ x  │ kex.tls12_classical          │ TLS 1.2 offered: classical fallback next   │
│                            │        │    │                              │ to hybrid TLS 1.3                          │
│ www.microsoft.com:443      │ info   │    │ kex.pq_hybrid                │ Hybrid post-quantum key exchange accepted  │
│                            │        │    │                              │ (X25519MLKEM768)                           │
│ www.microsoft.com:443      │ info   │ x  │ kex.classical_ec_groups      │ Classical elliptic-curve groups accepted   │
│                            │        │    │                              │ as fallback                                │
│ www.cloudflare.com:443     │ medium │ x  │ kex.tls12_rsa                │ TLS 1.2 RSA key exchange offered alongside │
│                            │        │    │                              │ forward-secret suites                      │
│ www.cloudflare.com:443     │ medium │    │ cert.ca_key_p256             │ CA key uses ECDSA P-256 (intermediate);    │
│                            │        │    │                              │ Chrome distrusts from 2027-03-15 (101      │
│                            │        │    │                              │ days)                                      │
│ www.cloudflare.com:443     │ low    │ x  │ cert.leaf_key_classical      │ Leaf certificate uses classical key (ECDSA │
│                            │        │    │                              │ secp256r1)                                 │
│ www.cloudflare.com:443     │ low    │ x  │ cert.leaf_sig_classical      │ Leaf certificate signed with classical     │
│                            │        │    │                              │ algorithm (ecdsa-with-SHA256)              │
│ www.cloudflare.com:443     │ low    │ x  │ cert.intermediates_classical │ Intermediate CA keys are classical         │
│ www.cloudflare.com:443     │ low    │ x  │ cert.root_classical          │ Trust anchor is classical (ECDSA           │
│                            │        │    │                              │ secp384r1)                                 │
│ www.cloudflare.com:443     │ info   │ x  │ kex.tls12_classical          │ TLS 1.2 offered: classical fallback next   │
│                            │        │    │                              │ to hybrid TLS 1.3                          │
│ www.cloudflare.com:443     │ info   │    │ kex.pq_hybrid                │ Hybrid post-quantum key exchange accepted  │
│                            │        │    │                              │ (X25519MLKEM768)                           │
│ www.cloudflare.com:443     │ info   │ x  │ kex.classical_ec_groups      │ Classical elliptic-curve groups accepted   │
│                            │        │    │                              │ as fallback                                │
│ www.cloudflare.com:443     │ info   │    │ cert.no_ocsp_stapling        │ No OCSP stapling                           │
│ www.activecampaign.com:443 │ medium │ x  │ kex.tls12_rsa                │ TLS 1.2 RSA key exchange offered alongside │
│                            │        │    │                              │ forward-secret suites                      │
│ www.activecampaign.com:443 │ low    │ x  │ cert.leaf_key_classical      │ Leaf certificate uses classical key        │
│                            │        │    │                              │ (RSA-2048)                                 │
│ www.activecampaign.com:443 │ low    │ x  │ cert.leaf_sig_classical      │ Leaf certificate signed with classical     │
│                            │        │    │                              │ algorithm (sha256WithRSAEncryption)        │
│ www.activecampaign.com:443 │ low    │ x  │ cert.intermediates_classical │ Intermediate CA keys are classical         │
│ www.activecampaign.com:443 │ low    │ x  │ cert.root_classical          │ Trust anchor is classical (RSA-2048)       │
│ www.activecampaign.com:443 │ info   │ x  │ kex.tls12_classical          │ TLS 1.2 offered: classical fallback next   │
│                            │        │    │                              │ to hybrid TLS 1.3                          │
│ www.activecampaign.com:443 │ info   │    │ kex.pq_hybrid                │ Hybrid post-quantum key exchange accepted  │
│                            │        │    │                              │ (X25519MLKEM768)                           │
│ www.activecampaign.com:443 │ info   │ x  │ kex.classical_ec_groups      │ Classical elliptic-curve groups accepted   │
│                            │        │    │                              │ as fallback                                │
└────────────────────────────┴────────┴────┴──────────────────────────────┴────────────────────────────────────────────┘
pqc-radar summary
┌──────────┬───────┐
│ Metric   │ Value │
├──────────┼───────┤
│ Modules  │ tls   │
│ Findings │ 33    │
│ Critical │ 0     │
│ High     │ 0     │
│ Errors   │ 0     │
└──────────┴───────┘
Per-host readiness (100 = best)
┌────────────────────────────┬───────┬──────┬──────┬────┐
│ Host                       │ Score │ Crit │ High │ QV │
├────────────────────────────┼───────┼──────┼──────┼────┤
│ www.oracle.com:443         │ 93    │ 0    │ 0    │ 6  │
│ www.microsoft.com:443      │ 88    │ 0    │ 0    │ 7  │
│ www.cloudflare.com:443     │ 83    │ 0    │ 0    │ 7  │
│ www.activecampaign.com:443 │ 88    │ 0    │ 0    │ 7  │
└────────────────────────────┴───────┴──────┴──────┴────┘
Scan detail
┌─────────────────────────┬───────┐
│ Key                     │ Value │
├─────────────────────────┼───────┤
│ tls_hosts               │ 4     │
│ tls_findings            │ 33    │
│ phase_inventory         │ 16    │
│ phase_enable_hybrid     │ 8     │
│ phase_disable_classical │ 3     │
│ phase_maintain          │ 6     │
└─────────────────────────┴───────┘
Findings JSON → /tmp/tls-sum.json
Reconcile on register: closed=0 kept_open=33
Registry: 33 controls upserted
```
