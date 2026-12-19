"""Current standard symmetric ciphers, hashes, and password KDFs.

Covers AES-128-GCM, AES-256-GCM, AES-128-CBC + HMAC-SHA256, AES-256-CBC + HMAC-SHA256,
SHA-256, SHA-384, Argon2id, and high-iteration PBKDF2-HMAC-SHA256.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from typing import Any

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_ARGON2ID_HASHER = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

DEFAULT_PBKDF2_SHA256_ITERATIONS = 600_000


def _pkcs7_pad(data: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    return padder.update(data) + padder.finalize()


def _pkcs7_unpad(data: bytes) -> bytes:
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(data) + unpadder.finalize()


# --- AEAD: AES-128-GCM & AES-256-GCM ---
def aes_gcm_encrypt(
    plaintext: bytes,
    key: bytes,
    aad: bytes | None = None,
) -> tuple[bytes, bytes]:
    if len(key) not in (16, 32):
        raise ValueError("AES-GCM key must be 16 or 32 bytes")
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ct


def aes_gcm_decrypt(
    nonce: bytes,
    ciphertext: bytes,
    key: bytes,
    aad: bytes | None = None,
) -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def aes_128_gcm_encrypt(plaintext: bytes, key: bytes | None = None, aad: bytes | None = None):
    k = key if key is not None else os.urandom(16)
    nonce, ct = aes_gcm_encrypt(plaintext, k, aad)
    return k, nonce, ct


def aes_256_gcm_encrypt(plaintext: bytes, key: bytes | None = None, aad: bytes | None = None):
    k = key if key is not None else os.urandom(32)
    nonce, ct = aes_gcm_encrypt(plaintext, k, aad)
    return k, nonce, ct


# --- Encrypt-then-MAC: AES-128-CBC / AES-256-CBC + HMAC-SHA256 ---
def aes_cbc_hmac_encrypt(
    plaintext: bytes,
    enc_key: bytes,
    mac_key: bytes,
) -> tuple[bytes, bytes, bytes]:
    if len(enc_key) not in (16, 32):
        raise ValueError("AES-CBC encryption key must be 16 or 32 bytes")
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    enc = cipher.encryptor()
    ct = enc.update(_pkcs7_pad(plaintext)) + enc.finalize()
    mac = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    return iv, ct, mac


def aes_cbc_hmac_decrypt(
    iv: bytes,
    ciphertext: bytes,
    mac: bytes,
    enc_key: bytes,
    mac_key: bytes,
) -> bytes:
    expected = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, mac):
        raise ValueError("HMAC-SHA256 verification failed: ciphertext tampered")
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    dec = cipher.decryptor()
    return _pkcs7_unpad(dec.update(ciphertext) + dec.finalize())


def aes_128_cbc_hmac_encrypt(
    plaintext: bytes,
    enc_key: bytes | None = None,
    mac_key: bytes | None = None,
):
    ek = enc_key if enc_key is not None else os.urandom(16)
    mk = mac_key if mac_key is not None else os.urandom(32)
    iv, ct, mac = aes_cbc_hmac_encrypt(plaintext, ek, mk)
    return ek, mk, iv, ct, mac


def aes_256_cbc_hmac_encrypt(
    plaintext: bytes,
    enc_key: bytes | None = None,
    mac_key: bytes | None = None,
):
    ek = enc_key if enc_key is not None else os.urandom(32)
    mk = mac_key if mac_key is not None else os.urandom(32)
    iv, ct, mac = aes_cbc_hmac_encrypt(plaintext, ek, mk)
    return ek, mk, iv, ct, mac


# --- Current Hash Functions ---
def sha256_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha384_digest(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


# --- Current Password KDFs ---
def argon2id_hash_password(password: str) -> str:
    return _ARGON2ID_HASHER.hash(password)


def argon2id_verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _ARGON2ID_HASHER.verify(stored_hash, password)
    except VerifyMismatchError:
        return False


def pbkdf2_sha256_hash_password(
    password: str,
    iterations: int = DEFAULT_PBKDF2_SHA256_ITERATIONS,
    salt: bytes | None = None,
) -> str:
    use_salt = salt if salt is not None else os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), use_salt, iterations, dklen=32)
    return f"pbkdf2_sha256${iterations}${use_salt.hex()}${dk.hex()}"


def pbkdf2_sha256_verify_password(stored_hash: str, password: str) -> bool:
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    iterations = int(parts[1])
    salt = bytes.fromhex(parts[2])
    expected = bytes.fromhex(parts[3])
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)
    return hmac.compare_digest(derived, expected)


def run_current_symmetric_demo(algorithm: str, plaintext: str) -> dict[str, Any]:
    raw = plaintext.encode("utf-8")
    aad = b"vaultlab-v1"

    if algorithm == "AES-128-GCM":
        key, nonce, ct = aes_128_gcm_encrypt(raw, aad=aad)
        pt = aes_gcm_decrypt(nonce, ct, key, aad=aad).decode("utf-8")
        return {
            "algorithm": algorithm,
            "classification": "current",
            "key_bits": 128,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
            "ciphertext_bytes": len(ct),
            "roundtrip_ok": pt == plaintext,
            "recovered_plaintext": pt,
            "quantum_note": "Grover's algorithm halves effective strength (~64-bit); AES-256-GCM preferred long term.",
        }

    if algorithm == "AES-256-GCM":
        key, nonce, ct = aes_256_gcm_encrypt(raw, aad=aad)
        pt = aes_gcm_decrypt(nonce, ct, key, aad=aad).decode("utf-8")
        return {
            "algorithm": algorithm,
            "classification": "current",
            "key_bits": 256,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
            "ciphertext_bytes": len(ct),
            "roundtrip_ok": pt == plaintext,
            "recovered_plaintext": pt,
            "quantum_note": "Quantum-resistant (~128-bit post-Grover security margin).",
        }

    if algorithm == "AES-128-CBC-HMAC-SHA256":
        ek, mk, iv, ct, mac = aes_128_cbc_hmac_encrypt(raw)
        pt = aes_cbc_hmac_decrypt(iv, ct, mac, ek, mk).decode("utf-8")
        return {
            "algorithm": algorithm,
            "classification": "current",
            "key_bits": 128,
            "nonce_b64": base64.b64encode(iv).decode("ascii"),
            "mac_b64": base64.b64encode(mac).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
            "ciphertext_bytes": len(ct),
            "roundtrip_ok": pt == plaintext,
            "recovered_plaintext": pt,
            "quantum_note": "Authenticated Encrypt-then-MAC; prefer AES-256-GCM for new systems.",
        }

    if algorithm == "AES-256-CBC-HMAC-SHA256":
        ek, mk, iv, ct, mac = aes_256_cbc_hmac_encrypt(raw)
        pt = aes_cbc_hmac_decrypt(iv, ct, mac, ek, mk).decode("utf-8")
        return {
            "algorithm": algorithm,
            "classification": "current",
            "key_bits": 256,
            "nonce_b64": base64.b64encode(iv).decode("ascii"),
            "mac_b64": base64.b64encode(mac).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
            "ciphertext_bytes": len(ct),
            "roundtrip_ok": pt == plaintext,
            "recovered_plaintext": pt,
            "quantum_note": "Quantum-resistant symmetric strength with Encrypt-then-MAC.",
        }

    raise ValueError(f"Unsupported current symmetric cipher: {algorithm}")


def run_current_hash_demo(algorithm: str, value: str) -> dict[str, Any]:
    if algorithm == "SHA-256":
        return {
            "algorithm": "SHA-256",
            "classification": "current",
            "digest_bits": 256,
            "output": sha256_digest(value.encode("utf-8")),
            "quantum_note": "Quantum-resistant (128-bit collision / preimage margin).",
        }
    if algorithm == "SHA-384":
        return {
            "algorithm": "SHA-384",
            "classification": "current",
            "digest_bits": 384,
            "output": sha384_digest(value.encode("utf-8")),
            "quantum_note": "Quantum-resistant (CNSA 2.0 aligned).",
        }
    if algorithm == "Argon2id":
        hashed = argon2id_hash_password(value)
        return {
            "algorithm": "Argon2id",
            "classification": "current",
            "digest_bits": 256,
            "output": hashed,
            "verified": argon2id_verify_password(hashed, value),
            "quantum_note": "Recommended memory-hard password KDF (OWASP primary).",
        }
    if algorithm == "PBKDF2-HMAC-SHA256":
        hashed = pbkdf2_sha256_hash_password(value)
        return {
            "algorithm": f"PBKDF2-HMAC-SHA256 ({DEFAULT_PBKDF2_SHA256_ITERATIONS} iters)",
            "classification": "current",
            "digest_bits": 256,
            "output": hashed,
            "verified": pbkdf2_sha256_verify_password(hashed, value),
            "quantum_note": "OWASP-aligned FIPS 140-compatible password KDF.",
        }
    raise ValueError(f"Unsupported current hash/KDF: {algorithm}")
