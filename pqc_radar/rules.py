"""Turn an sslyze AllScanCommandsAttempts into findings on a HostResult.

Severity: critical/high/medium are classical weaknesses. Findings flagged
quantum_vulnerable (QV) mark classical cryptography that a cryptographically
relevant quantum computer would break: RSA/ECC/DH key exchange and signatures.

Every finding also carries a migration phase (see model.PHASES) and a concrete
next action. Three scoring ideas are borrowed from phoenixshield/pqc-radar:
classical key-exchange findings are demoted to info when the host already
accepts a hybrid ML-KEM group, static RSA key exchange is medium rather than
high when forward-secret suites are offered alongside it, and a classical
leaf certificate with a long remaining lifetime is its own finding because
it widens the harvest-now-decrypt-later window.
"""

from __future__ import annotations

import datetime as dt
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed448,
    ed25519,
    rsa,
    x448,
    x25519,
)
from sslyze import ScanCommandAttemptStatusEnum

from .model import Finding, HostResult

WEAK_SUITE = re.compile(r"(RC4|3DES|DES_|NULL|EXPORT|anon|MD5|IDEA|SEED)", re.I)

# Chrome Root Program, CCADB public list, 2026-12-03: from 00:00:00 UTC on
# this date Chrome 164+ blocks TLS server certificates whose chain contains a
# CA certificate (root, subordinate or cross-certificate) with an ECDSA P-256
# (secp256r1) key. Subscriber (leaf) keys are not affected. Recommended
# replacement per CNSA 1.0: P-384, or RSA with a modulus of at least 3072.
# Primary: https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
# Coverage: https://thehackernews.com/2026/12/google-chrome-to-distrust-p-256-ca-keys.html
CHROME_P256_CA_DISTRUST = dt.date(2027, 3, 15)

# A classical leaf certificate with at least this many days left, or issued
# for longer than the CA/B Forum maximum of 398 days, keeps RSA/ECC
# authentication in place long enough to matter for migration planning.
LONG_LIVED_DAYS_LEFT = 365
MAX_VALIDITY_DAYS = 398

PHASE = {
    "proto.sslv2": "disable_classical",
    "proto.sslv3": "disable_classical",
    "proto.tls1_0": "disable_classical",
    "proto.tls1_1": "disable_classical",
    "cipher.weak": "disable_classical",
    "kex.tls12_rsa": "disable_classical",
    "kex.tls12_classical": "enable_hybrid",
    "kex.no_tls13": "enable_hybrid",
    "kex.no_pq_hybrid": "enable_hybrid",
    "kex.pq_hybrid": "maintain",
    "kex.classical_ec_groups": "enable_hybrid",
    "kex.ffdhe_groups": "enable_hybrid",
    "cert.leaf_key_weak": "disable_classical",
    "cert.leaf_key_classical": "inventory",
    "cert.leaf_sig_classical": "inventory",
    "cert.intermediates_classical": "inventory",
    "cert.root_classical": "inventory",
    "cert.long_lived_classical": "protect_high_value",
    "cert.ca_key_p256": "maintain",
    "cert.sha1": "disable_classical",
    "cert.untrusted": "maintain",
    "cert.hostname_mismatch": "maintain",
    "cert.expired": "maintain",
    "cert.expiring": "maintain",
    "cert.no_ocsp_stapling": "maintain",
    "cert.no_sct": "maintain",
    "tls.compression": "disable_classical",
    "tls.insecure_renegotiation": "disable_classical",
    "tls.client_renegotiation_dos": "disable_classical",
}


def _ok(attempt):
    return attempt.status == ScanCommandAttemptStatusEnum.COMPLETED and attempt.result is not None


def _add(hr: HostResult, check_id, title, severity, qv, detail, action="", **evidence):
    hr.findings.append(Finding(check_id, title, severity, qv, detail, evidence,
                               phase=PHASE.get(check_id, "inventory"), action=action))


def _key_desc(pub) -> tuple[str, bool, bool]:
    """Return (description, classical, weak)."""
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA-{pub.key_size}", True, pub.key_size < 2048
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA {pub.curve.name}", True, pub.curve.key_size < 256
    if isinstance(pub, dsa.DSAPublicKey):
        return f"DSA-{pub.key_size}", True, True
    if isinstance(pub, (ed25519.Ed25519PublicKey, x25519.X25519PublicKey)):
        return "Ed25519", True, False
    if isinstance(pub, (ed448.Ed448PublicKey, x448.X448PublicKey)):
        return "Ed448", True, False
    # Anything else (ML-DSA, SLH-DSA once cryptography exposes them) is PQ.
    return type(pub).__name__, False, False


def _sig_name(cert: x509.Certificate) -> str:
    try:
        return cert.signature_algorithm_oid._name  # noqa: SLF001
    except Exception:  # pragma: no cover
        return cert.signature_algorithm_oid.dotted_string


def _supports_hybrid(attempts) -> bool:
    attempt = attempts.supported_groups
    return _ok(attempt) and bool(attempt.result.supports_post_quantum_key_exchange)


def evaluate(attempts, hr: HostResult) -> None:
    hybrid = _supports_hybrid(attempts)
    _protocols(attempts, hr, hybrid)
    _groups(attempts, hr, hybrid)
    _certificate(attempts, hr)
    _misc(attempts, hr)


# --------------------------------------------------------------------------- protocols


def _protocols(attempts, hr: HostResult, hybrid: bool) -> None:
    enabled: dict[str, list[str]] = {}
    for name, label in (
        ("ssl_2_0_cipher_suites", "SSLv2"),
        ("ssl_3_0_cipher_suites", "SSLv3"),
        ("tls_1_0_cipher_suites", "TLS 1.0"),
        ("tls_1_1_cipher_suites", "TLS 1.1"),
        ("tls_1_2_cipher_suites", "TLS 1.2"),
        ("tls_1_3_cipher_suites", "TLS 1.3"),
    ):
        attempt = getattr(attempts, name)
        if not _ok(attempt):
            continue
        suites = [a.cipher_suite.name for a in attempt.result.accepted_cipher_suites]
        if suites:
            enabled[label] = suites
    hr.tls["protocols"] = {k: len(v) for k, v in enabled.items()}

    for legacy in ("SSLv2", "SSLv3"):
        if legacy in enabled:
            _add(hr, f"proto.{legacy.lower()}", f"{legacy} enabled", "critical", True,
                 f"{legacy} is broken and must be disabled.",
                 action=f"Disable {legacy} in the server or load balancer TLS policy.",
                 suites=enabled[legacy])
    for legacy in ("TLS 1.0", "TLS 1.1"):
        if legacy in enabled:
            _add(hr, "proto." + legacy.replace(" ", "").replace(".", "_").lower(),
                 f"{legacy} enabled", "high", True,
                 f"{legacy} is deprecated (RFC 8996) and has no post-quantum key exchange.",
                 action=f"Disable {legacy}; keep TLS 1.2 only for clients that cannot do 1.3.",
                 suites=enabled[legacy])

    all_suites = [s for v in enabled.values() for s in v]
    weak = sorted({s for s in all_suites if WEAK_SUITE.search(s)})
    if weak:
        _add(hr, "cipher.weak", "Weak cipher suites accepted", "high", False,
             "RC4, 3DES, NULL, EXPORT, anonymous or MD5 suites are accepted.",
             action="Remove the listed suites; keep AEAD suites (AES-GCM, ChaCha20-Poly1305) only.",
             suites=weak)

    tls12 = enabled.get("TLS 1.2", [])
    rsa_kex = sorted(s for s in tls12 if s.startswith("TLS_RSA_"))
    fs = sorted(s for s in tls12 if s.startswith(("TLS_ECDHE_", "TLS_DHE_")))
    if rsa_kex:
        forward_secret_offered = bool(fs) or "TLS 1.3" in enabled
        if forward_secret_offered:
            _add(hr, "kex.tls12_rsa", "TLS 1.2 RSA key exchange offered alongside forward-secret suites",
                 "medium", True,
                 "Static RSA key exchange has no forward secrecy and a quantum computer holding the "
                 "harvested traffic breaks it outright. Modern clients negotiate the ECDHE or TLS 1.3 "
                 "suites also offered here, so this is migration backlog rather than an emergency.",
                 action="Remove the TLS_RSA_* suites once legacy clients that need them are gone.",
                 suites=rsa_kex, forward_secret_also_offered=True)
        else:
            _add(hr, "kex.tls12_rsa", "TLS 1.2 RSA key exchange (no forward secrecy)", "high", True,
                 "Static RSA key exchange is the only key exchange offered on TLS 1.2. No forward "
                 "secrecy, and trivially broken by a quantum computer holding the harvested traffic.",
                 action="Enable ECDHE suites and TLS 1.3, then remove the TLS_RSA_* suites.",
                 suites=rsa_kex, forward_secret_also_offered=False)
    if fs:
        attempt = attempts.tls_1_2_cipher_suites
        curves = sorted({
            a.ephemeral_key.curve_name for a in attempt.result.accepted_cipher_suites
            if a.ephemeral_key is not None and getattr(a.ephemeral_key, "curve_name", None)
        })
        if hybrid:
            _add(hr, "kex.tls12_classical", "TLS 1.2 offered: classical fallback next to hybrid TLS 1.3",
                 "info", True,
                 "TLS 1.2 cannot negotiate hybrid post-quantum key exchange, but this host accepts a "
                 "hybrid group on TLS 1.3, so only clients that fall back to 1.2 remain exposed.",
                 action="Track the share of TLS 1.2 sessions and retire 1.2 when it is low enough.",
                 suites=len(fs), curves=curves)
        else:
            _add(hr, "kex.tls12_classical", "TLS 1.2 offered: classical (EC)DHE key exchange only", "low", True,
                 "TLS 1.2 cannot negotiate hybrid post-quantum key exchange. Sessions on this version remain "
                 "exposed to harvest-now-decrypt-later.",
                 action="Enable X25519MLKEM768 on TLS 1.3 so modern clients stop using classical key exchange.",
                 suites=len(fs), curves=curves)

    if "TLS 1.3" not in enabled:
        _add(hr, "kex.no_tls13", "TLS 1.3 not supported", "medium", True,
             "Hybrid post-quantum key exchange (X25519MLKEM768) requires TLS 1.3.",
             action="Enable TLS 1.3 on the terminating endpoint.")


# --------------------------------------------------------------------------- groups


def _groups(attempts, hr: HostResult, hybrid: bool) -> None:
    attempt = attempts.supported_groups
    if not _ok(attempt):
        return
    r = attempt.result
    pq = [g.name for g in r.supported_post_quantum_groups]
    ecg = [g.name for g in r.supported_elliptic_curve_groups]
    ffdhe = [g.name for g in r.supported_finite_field_dh_groups]
    hr.tls["groups"] = {"post_quantum": pq, "elliptic_curve": ecg, "ffdhe": ffdhe}

    if hybrid:
        _add(hr, "kex.pq_hybrid", f"Hybrid post-quantum key exchange accepted ({', '.join(pq)})", "info", False,
             "The server accepts a hybrid ML-KEM group, so TLS 1.3 sessions with modern clients are "
             "protected against harvest-now-decrypt-later.",
             action="Keep the hybrid group first in the server preference list and monitor its negotiation rate.",
             groups=pq)
    else:
        _add(hr, "kex.no_pq_hybrid", "No hybrid post-quantum key exchange", "low", True,
             "Server rejected every PQ/hybrid group (e.g. X25519MLKEM768). Not protected against "
             "harvest-now-decrypt-later.",
             action="Enable X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, or the CDN/LB setting).",
             rejected=[g.name for g in r.rejected_post_quantum_groups])
    if ecg:
        if hybrid:
            _add(hr, "kex.classical_ec_groups", "Classical elliptic-curve groups accepted as fallback", "info", True,
                 "ECDH groups are quantum-vulnerable but acceptable as the classical half of a hybrid "
                 "group and as fallback for clients without ML-KEM support.",
                 action="No change now; remove pure classical groups once client support allows.",
                 groups=ecg)
        else:
            _add(hr, "kex.classical_ec_groups", "Classical elliptic-curve groups accepted", "low", True,
                 "ECDH groups are quantum-vulnerable. Acceptable only as the classical half of a hybrid group.",
                 action="Add a hybrid group ahead of the classical ones.",
                 groups=ecg)
    if ffdhe:
        _add(hr, "kex.ffdhe_groups", "Finite-field DH groups accepted", "low", True,
             "FFDHE key exchange is quantum-vulnerable and slower than ECDH.",
             action="Drop FFDHE groups; ECDHE and hybrid groups cover every modern client.",
             groups=ffdhe)


# --------------------------------------------------------------------------- certificate


def _certificate(attempts, hr: HostResult) -> None:
    attempt = attempts.certificate_info
    if not _ok(attempt):
        return
    deployments = attempt.result.certificate_deployments
    if not deployments:
        return
    d = deployments[0]
    chain = d.received_certificate_chain
    leaf = chain[0]

    key_desc, classical, weak = _key_desc(leaf.public_key())
    sig = _sig_name(leaf)
    now = dt.datetime.now(dt.timezone.utc)
    days_left = (leaf.not_valid_after_utc - now).days
    validity_days = (leaf.not_valid_after_utc - leaf.not_valid_before_utc).days
    hr.tls["certificate"] = {
        "subject": leaf.subject.rfc4514_string(),
        "issuer": leaf.issuer.rfc4514_string(),
        "key": key_desc,
        "signature": sig,
        "not_before": leaf.not_valid_before_utc.isoformat(),
        "not_after": leaf.not_valid_after_utc.isoformat(),
        "days_left": days_left,
        "validity_days": validity_days,
        "chain_length": len(chain),
    }

    if weak:
        _add(hr, "cert.leaf_key_weak", f"Leaf certificate key too small ({key_desc})", "high", True,
             "Keys below RSA-2048 / P-256 are classically weak.",
             action="Reissue with at least RSA-3072 or P-384.", key=key_desc)
    elif classical:
        _add(hr, "cert.leaf_key_classical", f"Leaf certificate uses classical key ({key_desc})", "low", True,
             "Certificate authentication relies on RSA/ECC; migrate to ML-DSA once CAs issue it.",
             action="Record the key type in the crypto inventory; plan for ML-DSA or Merkle Tree Certificates.",
             key=key_desc)
        if days_left >= LONG_LIVED_DAYS_LEFT or validity_days > MAX_VALIDITY_DAYS:
            _add(hr, "cert.long_lived_classical",
                 f"Classical certificate valid for {days_left} more days ({validity_days}-day lifetime)",
                 "low", True,
                 "A classical leaf with a long remaining lifetime keeps RSA/ECC authentication in place "
                 "for longer and delays the point at which a PQ certificate can replace it.",
                 action="Prefer short-lived certificates (90 days or less) with automated renewal.",
                 days_left=days_left, validity_days=validity_days)
    if any(t in sig.lower() for t in ("rsa", "ecdsa", "dsa", "ed25519", "ed448")):
        _add(hr, "cert.leaf_sig_classical", f"Leaf certificate signed with classical algorithm ({sig})",
             "low", True, "The CA signature is RSA/ECDSA; a quantum adversary could forge it.",
             action="Nothing to change today; follow the CA's PQ issuance roadmap.", signature=sig)

    intermediates = chain[1:]
    inter_classical = [
        f"{c.subject.rfc4514_string()} [{_key_desc(c.public_key())[0]}]"
        for c in intermediates if _key_desc(c.public_key())[1]
    ]
    if inter_classical:
        _add(hr, "cert.intermediates_classical", "Intermediate CA keys are classical", "low", True,
             "Every CA in the served chain uses RSA/ECC.",
             action="Inventory only; the CA owns this key.", intermediates=inter_classical)

    roots = []
    for pv in d.path_validation_results:
        if pv.verified_certificate_chain:
            roots.append(pv.verified_certificate_chain[-1])
    if roots:
        root = roots[0]
        rdesc, rclassical, _ = _key_desc(root.public_key())
        if rclassical:
            _add(hr, "cert.root_classical", f"Trust anchor is classical ({rdesc})", "low", True,
                 "The root the chain validates to is RSA/ECC.",
                 action="Inventory only; root programs will add PQ anchors.",
                 root=root.subject.rfc4514_string(), key=rdesc)

    _chrome_p256_ca_keys(d, chain, leaf, hr)

    if d.verified_chain_has_sha1_signature:
        _add(hr, "cert.sha1", "SHA-1 signature in verified chain", "high", False,
             "SHA-1 signatures are forgeable.", action="Reissue the chain with SHA-256 or better.")

    failures = [pv.trust_store.name for pv in d.path_validation_results if not pv.was_validation_successful]
    if failures and len(failures) == len(d.path_validation_results):
        _add(hr, "cert.untrusted", "Certificate chain not trusted", "high", False,
             "Path validation failed against every trust store.",
             action="Serve the full intermediate chain or reissue from a publicly trusted CA.", stores=failures)
    mismatch = [pv for pv in d.path_validation_results
                if pv.validation_error and "hostname" in str(pv.validation_error).lower()]
    if mismatch:
        _add(hr, "cert.hostname_mismatch", "Certificate does not match hostname", "high", False,
             "Leaf certificate SAN does not cover the scanned hostname.",
             action="Reissue with the hostname in the SAN list.", error=str(mismatch[0].validation_error))

    if days_left < 0:
        _add(hr, "cert.expired", "Certificate expired", "high", False, "Leaf certificate is past notAfter.",
             action="Renew now.")
    elif days_left < 30:
        _add(hr, "cert.expiring", f"Certificate expires in {days_left} days", "medium", False,
             "Renew before expiry.", action="Renew and confirm the new chain has no P-256 CA key.",
             days_left=days_left)

    if d.ocsp_response is None:
        _add(hr, "cert.no_ocsp_stapling", "No OCSP stapling", "info", False,
             "Server did not staple an OCSP response.", action="Enable OCSP stapling on the endpoint.")
    if d.leaf_certificate_signed_certificate_timestamps_count == 0:
        _add(hr, "cert.no_sct", "No Certificate Transparency SCTs", "info", False,
             "Leaf certificate carries no embedded SCTs.", action="Reissue from a CA that embeds SCTs.")


def _chrome_p256_ca_keys(d, chain, leaf, hr: HostResult) -> None:
    """Flag any CA certificate (served intermediate or verified root/intermediate)
    whose key is ECDSA P-256. Chrome stops trusting such chains on
    CHROME_P256_CA_DISTRUST regardless of the leaf key."""
    cas: dict[bytes, dict[str, str]] = {}

    def consider(cert: x509.Certificate, role: str) -> None:
        pub = cert.public_key()
        if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != "secp256r1":
            return
        fp = cert.fingerprint(hashes.SHA256())
        if fp not in cas:
            cas[fp] = {"role": role, "subject": cert.subject.rfc4514_string(), "curve": pub.curve.name}

    for c in chain[1:]:
        consider(c, "intermediate")
    for pv in d.path_validation_results:
        vc = pv.verified_certificate_chain or []
        for i, c in enumerate(vc[1:], start=1):
            consider(c, "root" if i == len(vc) - 1 else "intermediate")
    if not cas:
        return

    today = dt.datetime.now(dt.timezone.utc).date()
    days = (CHROME_P256_CA_DISTRUST - today).days
    leaf_expiry = leaf.not_valid_after_utc.date()
    roles = sorted({c["role"] for c in cas.values()})
    where = " and ".join(roles)
    if days > 0:
        severity = "medium"
        title = f"CA key uses ECDSA P-256 ({where}); Chrome distrusts from {CHROME_P256_CA_DISTRUST} ({days} days)"
        detail = (
            "Chrome 164+ shows a certificate error for chains containing a P-256 CA key from "
            f"{CHROME_P256_CA_DISTRUST} 00:00 UTC (Chrome Root Program, CCADB list, 2026-12-03)."
        )
    else:
        severity = "high"
        title = f"CA key uses ECDSA P-256 ({where}); distrusted by Chrome since {CHROME_P256_CA_DISTRUST}"
        detail = (
            "Chrome 164+ shows a certificate error for chains containing a P-256 CA key "
            "(Chrome Root Program, CCADB list, 2026-12-03)."
        )
    action = "Reissue under a CA on P-384 or RSA >= 3072 (CNSA 1.0) before the date."
    if leaf_expiry < CHROME_P256_CA_DISTRUST:
        action = (
            f"The leaf expires {leaf_expiry}, before enforcement: make sure the renewal chains to a "
            "CA on P-384 or RSA >= 3072, not back to the same P-256 CA."
        )
    _add(hr, "cert.ca_key_p256", title, severity, False, detail, action=action,
         cas=list(cas.values()), enforcement_date=CHROME_P256_CA_DISTRUST.isoformat(),
         days_until_enforcement=days, leaf_not_after=leaf_expiry.isoformat())


# --------------------------------------------------------------------------- misc


def _misc(attempts, hr: HostResult) -> None:
    comp = attempts.tls_compression
    if _ok(comp) and comp.result.supports_compression:
        _add(hr, "tls.compression", "TLS compression enabled", "high", False, "Exposes CRIME.",
             action="Disable TLS compression.")
    reneg = attempts.session_renegotiation
    if _ok(reneg):
        if not reneg.result.supports_secure_renegotiation:
            _add(hr, "tls.insecure_renegotiation", "Secure renegotiation not supported", "high", False,
                 "Vulnerable to renegotiation MITM (CVE-2009-3555).",
                 action="Upgrade the TLS stack; every maintained library supports RFC 5746.")
        if reneg.result.is_vulnerable_to_client_renegotiation_dos:
            _add(hr, "tls.client_renegotiation_dos", "Client-initiated renegotiation allowed", "medium", False,
                 "Allows renegotiation DoS.", action="Disable client-initiated renegotiation.")
