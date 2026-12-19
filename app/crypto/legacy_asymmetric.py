"""TESTBED ONLY — Weak/deprecated classical asymmetric algorithms.

Covers RSA-1024 (PKCS#1 v1.5 encryption & signing), DSA-1024 signing, and
weak finite-field Diffie-Hellman (DH-1024 / RFC 2409 Oakley Group 2).
"""

from __future__ import annotations

import base64
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, padding, rsa

# RFC 2409 Section 6.2 — 1024-bit MODP Group (Group 2, weak today)
RFC2409_GROUP2_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"
    "FFFFFFFFFFFFFFFF",
    16,
)
RFC2409_GROUP2_G = 2


# --- RSA-1024 ---
def generate_rsa_1024() -> rsa.RSAPrivateKey:
    """Generate an insecure RSA-1024 keypair (below 2048-bit minimum)."""
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


def rsa_1024_encrypt(public_key: rsa.RSAPublicKey, plaintext: bytes) -> bytes:
    """Encrypt with legacy RSA PKCS#1 v1.5 padding (vulnerable to Bleichenbacher)."""
    return public_key.encrypt(plaintext, padding.PKCS1v15())


def rsa_1024_decrypt(private_key: rsa.RSAPrivateKey, ciphertext: bytes) -> bytes:
    return private_key.decrypt(ciphertext, padding.PKCS1v15())


def rsa_1024_sign(private_key: rsa.RSAPrivateKey, message: bytes) -> bytes:
    """Sign using RSA-1024 PKCS#1 v1.5 with SHA-1 (deprecated)."""
    return private_key.sign(message, padding.PKCS1v15(), hashes.SHA1())


def rsa_1024_verify(public_key: rsa.RSAPublicKey, message: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA1())
        return True
    except Exception:
        return False


# --- DSA-1024 ---
def generate_dsa_1024() -> dsa.DSAPrivateKey:
    """Generate a legacy DSA-1024 keypair (deprecated in FIPS 186-5)."""
    return dsa.generate_private_key(key_size=1024)


def dsa_1024_sign(private_key: dsa.DSAPrivateKey, message: bytes) -> bytes:
    return private_key.sign(message, hashes.SHA1())


def dsa_1024_verify(public_key: dsa.DSAPublicKey, message: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, message, hashes.SHA1())
        return True
    except Exception:
        return False


# --- DH-1024 ---
def generate_dh_1024_parameters() -> dh.DHParameters:
    """Explicitly generate weak 1024-bit finite-field DH parameters."""
    return dh.generate_parameters(generator=2, key_size=1024)


def get_rfc2409_group2_dh_1024_parameters() -> dh.DHParameters:
    """Return standard RFC 2409 Group 2 (1024-bit MODP) parameters instantaneously."""
    pn = dh.DHParameterNumbers(RFC2409_GROUP2_P, RFC2409_GROUP2_G)
    return pn.parameters()


def dh_1024_exchange(use_generated_params: bool = False) -> dict[str, Any]:
    params = (
        generate_dh_1024_parameters()
        if use_generated_params
        else get_rfc2409_group2_dh_1024_parameters()
    )
    alice_priv = params.generate_private_key()
    bob_priv = params.generate_private_key()
    alice_shared = alice_priv.exchange(bob_priv.public_key())
    bob_shared = bob_priv.exchange(alice_priv.public_key())
    pub_der = alice_priv.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return {
        "algorithm": "DH-1024",
        "classification": "deprecated",
        "key_bits": 1024,
        "public_key_bytes": len(pub_der),
        "shared_secret_bytes": len(alice_shared),
        "secrets_match": alice_shared == bob_shared,
        "issue": "1024-bit finite-field DH is vulnerable to Logjam precomputation and Shor's algorithm.",
    }


def run_legacy_asymmetric_demo(algorithm: str, message: str) -> dict[str, Any]:
    msg_bytes = message.encode("utf-8")
    t0 = time.perf_counter()

    if algorithm == "RSA-1024":
        priv = generate_rsa_1024()
        pub = priv.public_key()
        ct = rsa_1024_encrypt(pub, msg_bytes[:64])
        pt = rsa_1024_decrypt(priv, ct)
        sig = rsa_1024_sign(priv, msg_bytes)
        verified = rsa_1024_verify(pub, msg_bytes, sig)
        pub_der = pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return {
            "algorithm": "RSA-1024 (PKCS1v15 + SHA-1)",
            "classification": "broken",
            "key_bits": 1024,
            "public_key_bytes": len(pub_der),
            "signature_bytes": len(sig),
            "signature_b64": base64.b64encode(sig).decode("ascii"),
            "encrypt_roundtrip_ok": pt == msg_bytes[:64],
            "verified": verified,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "issue": "RSA-1024 factorable with sufficient resources; PKCS1v15 & SHA-1 deprecated.",
        }

    if algorithm == "DSA-1024":
        priv = generate_dsa_1024()
        pub = priv.public_key()
        sig = dsa_1024_sign(priv, msg_bytes)
        verified = dsa_1024_verify(pub, msg_bytes, sig)
        pub_der = pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return {
            "algorithm": "DSA-1024 (SHA-1)",
            "classification": "deprecated",
            "key_bits": 1024,
            "public_key_bytes": len(pub_der),
            "signature_bytes": len(sig),
            "signature_b64": base64.b64encode(sig).decode("ascii"),
            "verified": verified,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "issue": "DSA deprecated in FIPS 186-5; 1024-bit modulus is insecure.",
        }

    if algorithm == "DH-1024":
        res = dh_1024_exchange(use_generated_params=False)
        res["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        return res

    raise ValueError(f"Unsupported legacy asymmetric algorithm: {algorithm}")
