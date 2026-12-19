"""Core NIST Post-Quantum Cryptography (PQC) standards via pqcrypto.

Covers:
- FIPS 203 — ML-KEM: ML-KEM-512, ML-KEM-768, ML-KEM-1024
- FIPS 204 — ML-DSA: ML-DSA-44, ML-DSA-65, ML-DSA-87
- FIPS 205 — SLH-DSA: SHA2-128s, SHA2-128f, SHA2-192s, SHA2-256s, SHAKE-128s, SHAKE-128f
"""

from __future__ import annotations

import base64
import time
from typing import Any

from pqcrypto.kem import ml_kem_1024, ml_kem_512, ml_kem_768
from pqcrypto.sign import (
    ml_dsa_44,
    ml_dsa_65,
    ml_dsa_87,
    slh_dsa_sha2_128f,
    slh_dsa_sha2_128s,
    slh_dsa_sha2_192s,
    slh_dsa_sha2_256s,
    slh_dsa_shake_128f,
    slh_dsa_shake_128s,
)

KEM_SCHEMES: dict[str, dict[str, Any]] = {
    "ML-KEM-512": {"module": ml_kem_512, "standard": "FIPS 203", "nist_level": 1},
    "ML-KEM-768": {"module": ml_kem_768, "standard": "FIPS 203", "nist_level": 3},
    "ML-KEM-1024": {"module": ml_kem_1024, "standard": "FIPS 203", "nist_level": 5},
}

SIG_SCHEMES: dict[str, dict[str, Any]] = {
    "ML-DSA-44": {"module": ml_dsa_44, "standard": "FIPS 204", "nist_level": 2, "profile": "balanced"},
    "ML-DSA-65": {"module": ml_dsa_65, "standard": "FIPS 204", "nist_level": 3, "profile": "balanced"},
    "ML-DSA-87": {"module": ml_dsa_87, "standard": "FIPS 204", "nist_level": 5, "profile": "balanced"},
    "SLH-DSA-SHA2-128s": {
        "module": slh_dsa_sha2_128s,
        "standard": "FIPS 205",
        "nist_level": 1,
        "profile": "small (slower signing)",
    },
    "SLH-DSA-SHA2-128f": {
        "module": slh_dsa_sha2_128f,
        "standard": "FIPS 205",
        "nist_level": 1,
        "profile": "fast (larger signature)",
    },
    "SLH-DSA-SHA2-192s": {
        "module": slh_dsa_sha2_192s,
        "standard": "FIPS 205",
        "nist_level": 3,
        "profile": "small (slower signing)",
    },
    "SLH-DSA-SHA2-256s": {
        "module": slh_dsa_sha2_256s,
        "standard": "FIPS 205",
        "nist_level": 5,
        "profile": "small (largest security)",
    },
    "SLH-DSA-SHAKE-128s": {
        "module": slh_dsa_shake_128s,
        "standard": "FIPS 205",
        "nist_level": 1,
        "profile": "small (SHAKE256)",
    },
    "SLH-DSA-SHAKE-128f": {
        "module": slh_dsa_shake_128f,
        "standard": "FIPS 205",
        "nist_level": 1,
        "profile": "fast (SHAKE256)",
    },
}


def run_kem_demo(algorithm: str) -> dict[str, Any]:
    """Run keygen + encaps + decaps for a FIPS 203 ML-KEM scheme."""
    if algorithm not in KEM_SCHEMES:
        raise ValueError(f"Unsupported ML-KEM scheme: {algorithm}")
    meta = KEM_SCHEMES[algorithm]
    mod = meta["module"]

    t0 = time.perf_counter()
    pk, sk = mod.keygen()
    t1 = time.perf_counter()
    ct, ss_sender = mod.encaps(pk)
    t2 = time.perf_counter()
    ss_receiver = mod.decaps(sk, ct)
    t3 = time.perf_counter()

    return {
        "algorithm": algorithm,
        "standard": meta["standard"],
        "kind": "KEM",
        "classification": "pqc_fips",
        "nist_level": meta["nist_level"],
        "public_key_bytes": len(pk),
        "secret_key_bytes": len(sk),
        "ciphertext_bytes": len(ct),
        "shared_secret_bytes": len(ss_sender),
        "secrets_match": ss_sender == ss_receiver,
        "keygen_ms": round((t1 - t0) * 1000, 3),
        "encaps_ms": round((t2 - t1) * 1000, 3),
        "decaps_ms": round((t3 - t2) * 1000, 3),
        "total_ms": round((t3 - t0) * 1000, 3),
        "public_key_preview_b64": base64.b64encode(pk[:32]).decode("ascii"),
    }


def verify_pqc_signature(algorithm: str, pk: bytes, message: bytes, signature: bytes) -> bool:
    """Return True if valid, False otherwise (pqcrypto verify returns None or raises)."""
    mod = SIG_SCHEMES[algorithm]["module"]
    try:
        mod.verify(pk, message, signature)
        return True
    except Exception:
        return False


def run_signature_demo(algorithm: str, message: str = "VaultLab PQC test payload") -> dict[str, Any]:
    """Run keygen + sign + verify for a FIPS 204 ML-DSA or FIPS 205 SLH-DSA scheme."""
    if algorithm not in SIG_SCHEMES:
        raise ValueError(f"Unsupported PQC signature scheme: {algorithm}")
    meta = SIG_SCHEMES[algorithm]
    mod = meta["module"]
    msg = message.encode("utf-8")

    t0 = time.perf_counter()
    pk, sk = mod.keygen()
    t1 = time.perf_counter()
    sig = mod.sign(sk, msg)
    t2 = time.perf_counter()
    ok = verify_pqc_signature(algorithm, pk, msg, sig)
    t3 = time.perf_counter()

    return {
        "algorithm": algorithm,
        "standard": meta["standard"],
        "kind": "Signature",
        "classification": "pqc_fips",
        "nist_level": meta["nist_level"],
        "profile": meta["profile"],
        "public_key_bytes": len(pk),
        "secret_key_bytes": len(sk),
        "signature_bytes": len(sig),
        "signature_b64": base64.b64encode(sig).decode("ascii"),
        "public_key_b64": base64.b64encode(pk).decode("ascii"),
        "verified": ok,
        "keygen_ms": round((t1 - t0) * 1000, 3),
        "sign_ms": round((t2 - t1) * 1000, 3),
        "verify_ms": round((t3 - t2) * 1000, 3),
        "total_ms": round((t3 - t0) * 1000, 3),
    }


def benchmark_all_pqc(include_slow_slh: bool = False) -> list[dict[str, Any]]:
    """Benchmark FIPS 203/204/205 schemes and return size + latency rows."""
    results: list[dict[str, Any]] = []
    for name in KEM_SCHEMES:
        results.append(run_kem_demo(name))

    sig_names = [
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "SLH-DSA-SHA2-128f",
        "SLH-DSA-SHAKE-128f",
    ]
    if include_slow_slh:
        sig_names.extend(
            ["SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-256s", "SLH-DSA-SHAKE-128s"]
        )
    for name in sig_names:
        row = run_signature_demo(name, "VaultLab benchmark payload")
        # Omit huge full b64 blobs from benchmark overview table
        row.pop("signature_b64", None)
        row.pop("public_key_b64", None)
        results.append(row)
    return results


def get_pqc_size_catalog() -> list[dict[str, Any]]:
    """Instant byte-size catalog directly from pqcrypto constants (no keygen latency)."""
    catalog: list[dict[str, Any]] = []
    for name, meta in KEM_SCHEMES.items():
        mod = meta["module"]
        catalog.append(
            {
                "algorithm": name,
                "standard": meta["standard"],
                "kind": "KEM",
                "nist_level": meta["nist_level"],
                "public_key_bytes": mod.PUBLIC_KEY_SIZE,
                "secret_key_bytes": mod.SECRET_KEY_SIZE,
                "artifact_bytes": mod.CIPHERTEXT_SIZE,
                "artifact_label": "ciphertext",
            }
        )
    for name, meta in SIG_SCHEMES.items():
        mod = meta["module"]
        catalog.append(
            {
                "algorithm": name,
                "standard": meta["standard"],
                "kind": "Signature",
                "nist_level": meta["nist_level"],
                "profile": meta["profile"],
                "public_key_bytes": mod.PUBLIC_KEY_SIZE,
                "secret_key_bytes": mod.SECRET_KEY_SIZE,
                "artifact_bytes": mod.SIGNATURE_SIZE,
                "artifact_label": "signature",
            }
        )
    return catalog
