"""Current standard classical asymmetric cryptography (quantum-vulnerable).

Covers RSA-2048/3072 (OAEP + PSS/PKCS1v15), ECDSA (SECP256R1 / P-256 and
SECP384R1 / P-384), ECDH (X25519 and P-256), Ed25519, and DH-2048.
"""

from __future__ import annotations

import base64
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# RFC 3526 Group 14 — 2048-bit MODP Group (standard classical, quantum-vulnerable)
RFC3526_GROUP14_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
RFC3526_GROUP14_G = 2


# --- RSA-2048 & RSA-3072 ---
def generate_rsa_key(key_size: int = 2048) -> rsa.RSAPrivateKey:
    if key_size not in (2048, 3072, 4096):
        raise ValueError("Use 2048, 3072, or 4096 for current RSA")
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def rsa_oaep_encrypt(public_key: rsa.RSAPublicKey, plaintext: bytes) -> bytes:
    return public_key.encrypt(
        plaintext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_oaep_decrypt(private_key: rsa.RSAPrivateKey, ciphertext: bytes) -> bytes:
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_pss_sign(private_key: rsa.RSAPrivateKey, message: bytes) -> bytes:
    return private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def rsa_pss_verify(public_key: rsa.RSAPublicKey, message: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(
            signature,
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


def rsa_pkcs1v15_sign(private_key: rsa.RSAPrivateKey, message: bytes) -> bytes:
    return private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())


def rsa_pkcs1v15_verify(public_key: rsa.RSAPublicKey, message: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:
        return False


# --- ECDSA (SECP256R1 / P-256 & SECP384R1 / P-384) ---
def generate_ecdsa_p256() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def generate_ecdsa_p384() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP384R1())


def ecdsa_sign(private_key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    hash_alg = hashes.SHA384() if isinstance(private_key.curve, ec.SECP384R1) else hashes.SHA256()
    return private_key.sign(message, ec.ECDSA(hash_alg))


def ecdsa_verify(public_key: ec.EllipticCurvePublicKey, message: bytes, signature: bytes) -> bool:
    hash_alg = hashes.SHA384() if isinstance(public_key.curve, ec.SECP384R1) else hashes.SHA256()
    try:
        public_key.verify(signature, message, ec.ECDSA(hash_alg))
        return True
    except Exception:
        return False


# --- ECDH (X25519 & P-256) ---
def x25519_exchange() -> tuple[bytes, bytes, bytes]:
    alice = x25519.X25519PrivateKey.generate()
    bob = x25519.X25519PrivateKey.generate()
    alice_shared = alice.exchange(bob.public_key())
    bob_shared = bob.exchange(alice.public_key())
    assert alice_shared == bob_shared
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"vaultlab-x25519-kdf",
    ).derive(alice_shared)
    pub_raw = alice.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return pub_raw, alice_shared, derived


def ecdh_p256_exchange() -> tuple[bytes, bytes, bytes]:
    alice = ec.generate_private_key(ec.SECP256R1())
    bob = ec.generate_private_key(ec.SECP256R1())
    alice_shared = alice.exchange(ec.ECDH(), bob.public_key())
    bob_shared = bob.exchange(ec.ECDH(), alice.public_key())
    assert alice_shared == bob_shared
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"vaultlab-ecdh-p256-kdf",
    ).derive(alice_shared)
    pub_raw = alice.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return pub_raw, alice_shared, derived


# --- Ed25519 ---
def generate_ed25519() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def ed25519_sign(private_key: ed25519.Ed25519PrivateKey, message: bytes) -> bytes:
    return private_key.sign(message)


def ed25519_verify(public_key: ed25519.Ed25519PublicKey, message: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, message)
        return True
    except Exception:
        return False


# --- DH-2048 ---
def generate_dh_2048_parameters() -> dh.DHParameters:
    """Explicitly generate classical 2048-bit finite-field DH parameters."""
    return dh.generate_parameters(generator=2, key_size=2048)


def get_rfc3526_group14_dh_2048_parameters() -> dh.DHParameters:
    pn = dh.DHParameterNumbers(RFC3526_GROUP14_P, RFC3526_GROUP14_G)
    return pn.parameters()


def dh_2048_exchange(use_generated_params: bool = False) -> dict[str, Any]:
    params = (
        generate_dh_2048_parameters()
        if use_generated_params
        else get_rfc3526_group14_dh_2048_parameters()
    )
    alice = params.generate_private_key()
    bob = params.generate_private_key()
    alice_shared = alice.exchange(bob.public_key())
    bob_shared = bob.exchange(alice.public_key())
    pub_der = alice.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return {
        "algorithm": "DH-2048",
        "classification": "quantum_vulnerable",
        "key_bits": 2048,
        "public_key_bytes": len(pub_der),
        "shared_secret_bytes": len(alice_shared),
        "secrets_match": alice_shared == bob_shared,
        "quantum_note": "Standard today, but vulnerable to Shor's algorithm (HNDL risk).",
    }


def run_current_asymmetric_demo(algorithm: str, message: str) -> dict[str, Any]:
    msg = message.encode("utf-8")
    t0 = time.perf_counter()

    if algorithm in ("RSA-2048", "RSA-3072"):
        bits = 2048 if algorithm == "RSA-2048" else 3072
        priv = generate_rsa_key(bits)
        pub = priv.public_key()
        ct = rsa_oaep_encrypt(pub, msg[:120])
        pt = rsa_oaep_decrypt(priv, ct)
        sig_pss = rsa_pss_sign(priv, msg)
        sig_pkcs = rsa_pkcs1v15_sign(priv, msg)
        pub_der = pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return {
            "algorithm": algorithm,
            "classification": "quantum_vulnerable",
            "key_bits": bits,
            "public_key_bytes": len(pub_der),
            "signature_bytes": len(sig_pss),
            "signature_b64": base64.b64encode(sig_pss).decode("ascii"),
            "encrypt_roundtrip_ok": pt == msg[:120],
            "verified_pss": rsa_pss_verify(pub, msg, sig_pss),
            "verified_pkcs1v15": rsa_pkcs1v15_verify(pub, msg, sig_pkcs),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "quantum_note": "Quantum-vulnerable; migrate KEM to ML-KEM and signatures to ML-DSA.",
        }

    if algorithm in ("ECDSA-P256", "ECDSA-P384"):
        priv = generate_ecdsa_p256() if algorithm == "ECDSA-P256" else generate_ecdsa_p384()
        pub = priv.public_key()
        sig = ecdsa_sign(priv, msg)
        pub_der = pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return {
            "algorithm": algorithm,
            "classification": "quantum_vulnerable",
            "key_bits": 256 if algorithm == "ECDSA-P256" else 384,
            "public_key_bytes": len(pub_der),
            "signature_bytes": len(sig),
            "signature_b64": base64.b64encode(sig).decode("ascii"),
            "verified": ecdsa_verify(pub, msg, sig),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "quantum_note": "Quantum-vulnerable (ECDLP broken by Shor's algorithm).",
        }

    if algorithm == "Ed25519":
        priv = generate_ed25519()
        pub = priv.public_key()
        sig = ed25519_sign(priv, msg)
        pub_raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return {
            "algorithm": "Ed25519",
            "classification": "quantum_vulnerable",
            "key_bits": 256,
            "public_key_bytes": len(pub_raw),
            "signature_bytes": len(sig),
            "signature_b64": base64.b64encode(sig).decode("ascii"),
            "verified": ed25519_verify(pub, msg, sig),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "quantum_note": "Compact 64 B signature today; quantum-vulnerable (migrate to ML-DSA).",
        }

    if algorithm == "X25519":
        pub_raw, ss, derived = x25519_exchange()
        return {
            "algorithm": "X25519",
            "classification": "quantum_vulnerable",
            "key_bits": 256,
            "public_key_bytes": len(pub_raw),
            "shared_secret_bytes": len(ss),
            "derived_key_bytes": len(derived),
            "secrets_match": True,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "quantum_note": "Combine with ML-KEM-768 in hybrid X25519MLKEM768.",
        }

    if algorithm == "ECDH-P256":
        pub_raw, ss, derived = ecdh_p256_exchange()
        return {
            "algorithm": "ECDH-P256",
            "classification": "quantum_vulnerable",
            "key_bits": 256,
            "public_key_bytes": len(pub_raw),
            "shared_secret_bytes": len(ss),
            "derived_key_bytes": len(derived),
            "secrets_match": True,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "quantum_note": "Quantum-vulnerable; migrate to SecP256r1MLKEM768 or ML-KEM-768.",
        }

    if algorithm == "DH-2048":
        res = dh_2048_exchange(use_generated_params=False)
        res["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        return res

    raise ValueError(f"Unsupported current asymmetric algorithm: {algorithm}")
