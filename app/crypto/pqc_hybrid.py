"""Hybrid / crypto-agile transition wrappers.

- Hybrid Key Exchange: X25519 + ML-KEM-768 combined via HKDF-SHA256
- Dual-Verification Signature Wrapper: ECDSA-P256 + ML-DSA-65
"""

from __future__ import annotations

import base64
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem import ml_kem_768
from pqcrypto.sign import ml_dsa_65

HYBRID_KEM_INFO = b"VaultLab-Hybrid-X25519-ML-KEM-768-v1"


def hybrid_x25519_mlkem768_exchange() -> dict[str, Any]:
    """Perform hybrid X25519 + ML-KEM-768 key exchange combined with HKDF-SHA256."""
    t0 = time.perf_counter()

    # Recipient generates classical + PQC keypairs
    r_x25519_priv = x25519.X25519PrivateKey.generate()
    r_x25519_pub = r_x25519_priv.public_key()
    r_kem_pk, r_kem_sk = ml_kem_768.keygen()

    # Sender generates ephemeral X25519 and encapsulates ML-KEM-768
    s_x25519_priv = x25519.X25519PrivateKey.generate()
    s_x25519_pub = s_x25519_priv.public_key()
    s_x25519_ss = s_x25519_priv.exchange(r_x25519_pub)
    kem_ct, s_kem_ss = ml_kem_768.encaps(r_kem_pk)

    sender_ikm = s_x25519_ss + s_kem_ss
    sender_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=HYBRID_KEM_INFO,
    ).derive(sender_ikm)

    # Recipient decapsulates both and combines identically
    r_x25519_ss = r_x25519_priv.exchange(s_x25519_pub)
    r_kem_ss = ml_kem_768.decaps(r_kem_sk, kem_ct)
    recipient_ikm = r_x25519_ss + r_kem_ss
    recipient_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=HYBRID_KEM_INFO,
    ).derive(recipient_ikm)

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
    x25519_pub_bytes = r_x25519_pub.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )

    return {
        "algorithm": "X25519+ML-KEM-768 (HKDF-SHA256)",
        "classification": "pqc_hybrid",
        "classical_public_key_bytes": len(x25519_pub_bytes),
        "pqc_public_key_bytes": len(r_kem_pk),
        "combined_public_key_bytes": len(x25519_pub_bytes) + len(r_kem_pk),
        "classical_ephemeral_bytes": len(x25519_pub_bytes),
        "pqc_ciphertext_bytes": len(kem_ct),
        "combined_wire_bytes": len(x25519_pub_bytes) + len(kem_ct),
        "derived_key_bytes": len(sender_key),
        "secrets_match": sender_key == recipient_key,
        "derived_key_preview_hex": sender_key[:8].hex(),
        "elapsed_ms": elapsed_ms,
    }


def generate_dual_signer_keypair() -> dict[str, Any]:
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    pqc_pk, pqc_sk = ml_dsa_65.keygen()
    return {
        "ec_priv": ec_priv,
        "ec_pub": ec_priv.public_key(),
        "pqc_sk": pqc_sk,
        "pqc_pk": pqc_pk,
    }


def dual_sign(keypair: dict[str, Any], message: bytes) -> dict[str, Any]:
    """Create a fail-closed dual signature envelope (ECDSA-P256 + ML-DSA-65)."""
    ec_sig = keypair["ec_priv"].sign(message, ec.ECDSA(hashes.SHA256()))
    pqc_sig = ml_dsa_65.sign(keypair["pqc_sk"], message)
    ec_pub_der = keypair["ec_pub"].public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return {
        "classical_alg": "ECDSA-P256",
        "pqc_alg": "ML-DSA-65",
        "classical_sig_b64": base64.b64encode(ec_sig).decode("ascii"),
        "pqc_sig_b64": base64.b64encode(pqc_sig).decode("ascii"),
        "classical_sig_bytes": len(ec_sig),
        "pqc_sig_bytes": len(pqc_sig),
        "classical_pub_b64": base64.b64encode(ec_pub_der).decode("ascii"),
        "pqc_pub_b64": base64.b64encode(keypair["pqc_pk"]).decode("ascii"),
        "verification_mode": "dual_required",
    }


def dual_verify(envelope: dict[str, Any], message: bytes) -> dict[str, Any]:
    """Verify BOTH ECDSA-P256 and ML-DSA-65 signatures (fail-closed)."""
    ec_ok = False
    pqc_ok = False

    try:
        ec_pub = serialization.load_der_public_key(
            base64.b64decode(envelope["classical_pub_b64"])
        )
        ec_sig = base64.b64decode(envelope["classical_sig_b64"])
        ec_pub.verify(ec_sig, message, ec.ECDSA(hashes.SHA256()))
        ec_ok = True
    except Exception:
        ec_ok = False

    try:
        pqc_pk = base64.b64decode(envelope["pqc_pub_b64"])
        pqc_sig = base64.b64decode(envelope["pqc_sig_b64"])
        ml_dsa_65.verify(pqc_pk, message, pqc_sig)
        pqc_ok = True
    except Exception:
        pqc_ok = False

    return {
        "classical_verified": ec_ok,
        "pqc_verified": pqc_ok,
        "dual_verified": ec_ok and pqc_ok,
        "verification_mode": "dual_required",
    }


def run_dual_signature_demo(message: str = "VaultLab dual-signed authorization") -> dict[str, Any]:
    msg = message.encode("utf-8")
    t0 = time.perf_counter()
    kp = generate_dual_signer_keypair()
    env = dual_sign(kp, msg)
    ver = dual_verify(env, msg)
    return {
        "algorithm": "ECDSA-P256 + ML-DSA-65",
        "classification": "pqc_hybrid",
        "classical_sig_bytes": env["classical_sig_bytes"],
        "pqc_sig_bytes": env["pqc_sig_bytes"],
        "total_sig_bytes": env["classical_sig_bytes"] + env["pqc_sig_bytes"],
        **ver,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
        "envelope": env,
    }
