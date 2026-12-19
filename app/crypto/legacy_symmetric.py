"""TESTBED ONLY — Intentionally insecure legacy symmetric ciphers & anti-patterns.

Covers broken/deprecated ciphers (DES, 3DES 2-key & 3-key, RC4/ARC4, RC2,
Blowfish, CAST5/CAST-128, IDEA, SEED), insecure modes (AES-ECB, CFB, CFB8, OFB,
unauthenticated AES-CBC), hardcoded keys/IVs/salts, and weak PRNG token generation.
"""

from __future__ import annotations

import base64
import random
from typing import Any

from Crypto.Cipher import DES
from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit_algorithms
from cryptography.hazmat.decrepit.ciphers import modes as decrepit_modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# Intentionally insecure coding anti-patterns for static AST / secret scanners
HARDCODED_LEGACY_KEY: bytes = b"VaultLabHardKey1"  # 16-byte static AES/SEED/IDEA key
HARDCODED_DES_KEY: bytes = b"DESKEY56"  # 8-byte DES key (56-bit effective)
HARDCODED_3DES_2KEY: bytes = b"TwoKey3DES_16B!!"  # 16-byte 2-key Triple DES
HARDCODED_3DES_3KEY: bytes = b"ThreeKey3DES_24BytesKey!"  # 24-byte 3-key Triple DES
HARDCODED_BLOWFISH_KEY: bytes = b"BlowfishDemoKey!"  # 16-byte key
HARDCODED_CAST5_KEY: bytes = b"CAST5DemoKey128!"  # 16-byte key
HARDCODED_RC4_KEY: bytes = b"RC4WeakKey123456"  # 16-byte stream key
HARDCODED_RC2_KEY: bytes = b"RC2WeakKey123456"  # 16-byte key
STATIC_LEGACY_IV: bytes = b"0123456789ABCDEF"  # 16-byte static IV / nonce reuse
STATIC_LEGACY_IV_8: bytes = b"12345678"  # 8-byte static IV for 64-bit block ciphers
SHORT_HARDCODED_SALT: bytes = b"1234"  # Intentionally short static salt


def _pkcs7_pad(data: bytes, block_size_bits: int) -> bytes:
    padder = padding.PKCS7(block_size_bits).padder()
    return padder.update(data) + padder.finalize()


def _pkcs7_unpad(data: bytes, block_size_bits: int) -> bytes:
    unpadder = padding.PKCS7(block_size_bits).unpadder()
    return unpadder.update(data) + unpadder.finalize()


# --- Weak PRNG anti-pattern ---
def generate_weak_session_token(length: int = 16) -> str:
    """Generate a predictable session token using random.randint (INSECURE)."""
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return "".join(alphabet[random.randint(0, len(alphabet) - 1)] for _ in range(length))


# --- Single DES (56-bit effective key, 64-bit block) ---
def des_ecb_encrypt(plaintext: bytes, key: bytes = HARDCODED_DES_KEY) -> bytes:
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(_pkcs7_pad(plaintext, 64))


def des_ecb_decrypt(ciphertext: bytes, key: bytes = HARDCODED_DES_KEY) -> bytes:
    cipher = DES.new(key, DES.MODE_ECB)
    return _pkcs7_unpad(cipher.decrypt(ciphertext), 64)


# --- Triple DES (3DES) — 2-key (16 B) and 3-key (24 B) ---
def triple_des_2key_encrypt(
    plaintext: bytes,
    key: bytes = HARDCODED_3DES_2KEY,
    iv: bytes = STATIC_LEGACY_IV_8,
) -> bytes:
    if len(key) != 16:
        raise ValueError("2-key 3DES requires a 16-byte key")
    cipher = Cipher(decrepit_algorithms.TripleDES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    return enc.update(_pkcs7_pad(plaintext, 64)) + enc.finalize()


def triple_des_2key_decrypt(
    ciphertext: bytes,
    key: bytes = HARDCODED_3DES_2KEY,
    iv: bytes = STATIC_LEGACY_IV_8,
) -> bytes:
    if len(key) != 16:
        raise ValueError("2-key 3DES requires a 16-byte key")
    cipher = Cipher(decrepit_algorithms.TripleDES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    return _pkcs7_unpad(dec.update(ciphertext) + dec.finalize(), 64)


def triple_des_3key_encrypt(
    plaintext: bytes,
    key: bytes = HARDCODED_3DES_3KEY,
    iv: bytes = STATIC_LEGACY_IV_8,
) -> bytes:
    if len(key) != 24:
        raise ValueError("3-key 3DES requires a 24-byte key")
    cipher = Cipher(decrepit_algorithms.TripleDES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    return enc.update(_pkcs7_pad(plaintext, 64)) + enc.finalize()


def triple_des_3key_decrypt(
    ciphertext: bytes,
    key: bytes = HARDCODED_3DES_3KEY,
    iv: bytes = STATIC_LEGACY_IV_8,
) -> bytes:
    if len(key) != 24:
        raise ValueError("3-key 3DES requires a 24-byte key")
    cipher = Cipher(decrepit_algorithms.TripleDES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    return _pkcs7_unpad(dec.update(ciphertext) + dec.finalize(), 64)


# --- RC4 / ARC4 ---
def rc4_encrypt(plaintext: bytes, key: bytes = HARDCODED_RC4_KEY) -> bytes:
    cipher = Cipher(decrepit_algorithms.ARC4(key), mode=None)
    enc = cipher.encryptor()
    return enc.update(plaintext) + enc.finalize()


def rc4_decrypt(ciphertext: bytes, key: bytes = HARDCODED_RC4_KEY) -> bytes:
    # RC4 is symmetric XOR stream cipher
    return rc4_encrypt(ciphertext, key=key)


# --- RC2 ---
def rc2_encrypt(
    plaintext: bytes,
    key: bytes = HARDCODED_RC2_KEY,
    iv: bytes = STATIC_LEGACY_IV_8,
) -> bytes:
    cipher = Cipher(decrepit_algorithms.RC2(key), modes.CBC(iv))
    enc = cipher.encryptor()
    return enc.update(_pkcs7_pad(plaintext, 64)) + enc.finalize()


def rc2_decrypt(
    ciphertext: bytes,
    key: bytes = HARDCODED_RC2_KEY,
    iv: bytes = STATIC_LEGACY_IV_8,
) -> bytes:
    cipher = Cipher(decrepit_algorithms.RC2(key), modes.CBC(iv))
    dec = cipher.decryptor()
    return _pkcs7_unpad(dec.update(ciphertext) + dec.finalize(), 64)


# --- Blowfish (64-bit block) ---
def blowfish_encrypt(
    plaintext: bytes,
    key: bytes = HARDCODED_BLOWFISH_KEY,
    iv: bytes = STATIC_LEGACY_IV_8,
) -> bytes:
    cipher = Cipher(decrepit_algorithms.Blowfish(key), modes.CBC(iv))
    enc = cipher.encryptor()
    return enc.update(_pkcs7_pad(plaintext, 64)) + enc.finalize()


def blowfish_decrypt(
    ciphertext: bytes,
    key: bytes = HARDCODED_BLOWFISH_KEY,
    iv: bytes = STATIC_LEGACY_IV_8,
) -> bytes:
    cipher = Cipher(decrepit_algorithms.Blowfish(key), modes.CBC(iv))
    dec = cipher.decryptor()
    return _pkcs7_unpad(dec.update(ciphertext) + dec.finalize(), 64)


# --- CAST5 / CAST-128 ---
def cast5_encrypt(
    plaintext: bytes,
    key: bytes = HARDCODED_CAST5_KEY,
    iv: bytes = STATIC_LEGACY_IV_8,
) -> bytes:
    cipher = Cipher(decrepit_algorithms.CAST5(key), modes.CBC(iv))
    enc = cipher.encryptor()
    return enc.update(_pkcs7_pad(plaintext, 64)) + enc.finalize()


def cast5_decrypt(
    ciphertext: bytes,
    key: bytes = HARDCODED_CAST5_KEY,
    iv: bytes = STATIC_LEGACY_IV_8,
) -> bytes:
    cipher = Cipher(decrepit_algorithms.CAST5(key), modes.CBC(iv))
    dec = cipher.decryptor()
    return _pkcs7_unpad(dec.update(ciphertext) + dec.finalize(), 64)


# --- IDEA (64-bit block) ---
def idea_encrypt(
    plaintext: bytes,
    key: bytes = HARDCODED_LEGACY_KEY,
    iv: bytes = STATIC_LEGACY_IV_8,
) -> bytes:
    cipher = Cipher(decrepit_algorithms.IDEA(key), modes.CBC(iv))
    enc = cipher.encryptor()
    return enc.update(_pkcs7_pad(plaintext, 64)) + enc.finalize()


def idea_decrypt(
    ciphertext: bytes,
    key: bytes = HARDCODED_LEGACY_KEY,
    iv: bytes = STATIC_LEGACY_IV_8,
) -> bytes:
    cipher = Cipher(decrepit_algorithms.IDEA(key), modes.CBC(iv))
    dec = cipher.decryptor()
    return _pkcs7_unpad(dec.update(ciphertext) + dec.finalize(), 64)


# --- SEED (128-bit block) ---
def seed_encrypt(
    plaintext: bytes,
    key: bytes = HARDCODED_LEGACY_KEY,
    iv: bytes = STATIC_LEGACY_IV,
) -> bytes:
    cipher = Cipher(decrepit_algorithms.SEED(key), modes.CBC(iv))
    enc = cipher.encryptor()
    return enc.update(_pkcs7_pad(plaintext, 128)) + enc.finalize()


def seed_decrypt(
    ciphertext: bytes,
    key: bytes = HARDCODED_LEGACY_KEY,
    iv: bytes = STATIC_LEGACY_IV,
) -> bytes:
    cipher = Cipher(decrepit_algorithms.SEED(key), modes.CBC(iv))
    dec = cipher.decryptor()
    return _pkcs7_unpad(dec.update(ciphertext) + dec.finalize(), 128)


# --- Insecure AES modes: ECB, CFB, CFB8, OFB, unauthenticated CBC ---
def aes_ecb_encrypt(plaintext: bytes, key: bytes = HARDCODED_LEGACY_KEY) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    enc = cipher.encryptor()
    return enc.update(_pkcs7_pad(plaintext, 128)) + enc.finalize()


def aes_ecb_decrypt(ciphertext: bytes, key: bytes = HARDCODED_LEGACY_KEY) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    dec = cipher.decryptor()
    return _pkcs7_unpad(dec.update(ciphertext) + dec.finalize(), 128)


def aes_cfb_encrypt(
    plaintext: bytes,
    key: bytes = HARDCODED_LEGACY_KEY,
    iv: bytes = STATIC_LEGACY_IV,
) -> bytes:
    cipher = Cipher(algorithms.AES(key), decrepit_modes.CFB(iv))
    enc = cipher.encryptor()
    return enc.update(plaintext) + enc.finalize()


def aes_cfb_decrypt(
    ciphertext: bytes,
    key: bytes = HARDCODED_LEGACY_KEY,
    iv: bytes = STATIC_LEGACY_IV,
) -> bytes:
    cipher = Cipher(algorithms.AES(key), decrepit_modes.CFB(iv))
    dec = cipher.decryptor()
    return dec.update(ciphertext) + dec.finalize()


def aes_cfb8_encrypt(
    plaintext: bytes,
    key: bytes = HARDCODED_LEGACY_KEY,
    iv: bytes = STATIC_LEGACY_IV,
) -> bytes:
    cipher = Cipher(algorithms.AES(key), decrepit_modes.CFB8(iv))
    enc = cipher.encryptor()
    return enc.update(plaintext) + enc.finalize()


def aes_cfb8_decrypt(
    ciphertext: bytes,
    key: bytes = HARDCODED_LEGACY_KEY,
    iv: bytes = STATIC_LEGACY_IV,
) -> bytes:
    cipher = Cipher(algorithms.AES(key), decrepit_modes.CFB8(iv))
    dec = cipher.decryptor()
    return dec.update(ciphertext) + dec.finalize()


def aes_ofb_encrypt(
    plaintext: bytes,
    key: bytes = HARDCODED_LEGACY_KEY,
    iv: bytes = STATIC_LEGACY_IV,
) -> bytes:
    cipher = Cipher(algorithms.AES(key), decrepit_modes.OFB(iv))
    enc = cipher.encryptor()
    return enc.update(plaintext) + enc.finalize()


def aes_ofb_decrypt(
    ciphertext: bytes,
    key: bytes = HARDCODED_LEGACY_KEY,
    iv: bytes = STATIC_LEGACY_IV,
) -> bytes:
    cipher = Cipher(algorithms.AES(key), decrepit_modes.OFB(iv))
    dec = cipher.decryptor()
    return dec.update(ciphertext) + dec.finalize()


def aes_cbc_unauthenticated_encrypt(
    plaintext: bytes,
    key: bytes = HARDCODED_LEGACY_KEY,
    iv: bytes = STATIC_LEGACY_IV,
) -> bytes:
    """AES-CBC without HMAC/AEAD authentication (vulnerable to padding oracle/malleability)."""
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    return enc.update(_pkcs7_pad(plaintext, 128)) + enc.finalize()


def aes_cbc_unauthenticated_decrypt(
    ciphertext: bytes,
    key: bytes = HARDCODED_LEGACY_KEY,
    iv: bytes = STATIC_LEGACY_IV,
) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    return _pkcs7_unpad(dec.update(ciphertext) + dec.finalize(), 128)


LEGACY_SYMMETRIC_REGISTRY: dict[str, dict[str, Any]] = {
    "DES-ECB": {
        "enc": des_ecb_encrypt,
        "dec": des_ecb_decrypt,
        "status": "broken",
        "key_bits": 56,
        "block_bits": 64,
        "issue": "56-bit key brute-forceable; ECB mode leaks patterns.",
    },
    "3DES-2KEY-CBC": {
        "enc": triple_des_2key_encrypt,
        "dec": triple_des_2key_decrypt,
        "status": "deprecated",
        "key_bits": 112,
        "block_bits": 64,
        "issue": "64-bit block (Sweet32), static IV, disallowed by NIST SP 800-131A.",
    },
    "3DES-3KEY-CBC": {
        "enc": triple_des_3key_encrypt,
        "dec": triple_des_3key_decrypt,
        "status": "deprecated",
        "key_bits": 168,
        "block_bits": 64,
        "issue": "64-bit block (Sweet32), static IV, deprecated in favor of AES-GCM.",
    },
    "RC4": {
        "enc": rc4_encrypt,
        "dec": rc4_decrypt,
        "status": "broken",
        "key_bits": 128,
        "block_bits": None,
        "issue": "Severe keystream biases; prohibited in TLS (RFC 7465).",
    },
    "RC2": {
        "enc": rc2_encrypt,
        "dec": rc2_decrypt,
        "status": "deprecated",
        "key_bits": 128,
        "block_bits": 64,
        "issue": "Obsolete 64-bit cipher susceptible to related-key attacks.",
    },
    "Blowfish": {
        "enc": blowfish_encrypt,
        "dec": blowfish_decrypt,
        "status": "deprecated",
        "key_bits": 128,
        "block_bits": 64,
        "issue": "64-bit block size vulnerable to birthday attacks (Sweet32).",
    },
    "CAST5": {
        "enc": cast5_encrypt,
        "dec": cast5_decrypt,
        "status": "deprecated",
        "key_bits": 128,
        "block_bits": 64,
        "issue": "Legacy 64-bit block cipher moved to cryptography.hazmat.decrepit.",
    },
    "IDEA": {
        "enc": idea_encrypt,
        "dec": idea_decrypt,
        "status": "deprecated",
        "key_bits": 128,
        "block_bits": 64,
        "issue": "Legacy 64-bit block cipher moved to cryptography.hazmat.decrepit.",
    },
    "SEED": {
        "enc": seed_encrypt,
        "dec": seed_decrypt,
        "status": "deprecated",
        "key_bits": 128,
        "block_bits": 128,
        "issue": "Deprecated regional legacy cipher moved to decrepit module.",
    },
    "AES-ECB": {
        "enc": aes_ecb_encrypt,
        "dec": aes_ecb_decrypt,
        "status": "broken",
        "key_bits": 128,
        "block_bits": 128,
        "issue": "ECB mode preserves identical plaintext blocks; hardcoded key.",
    },
    "AES-CFB": {
        "enc": aes_cfb_encrypt,
        "dec": aes_cfb_decrypt,
        "status": "deprecated",
        "key_bits": 128,
        "block_bits": 128,
        "issue": "Decrepit unauthenticated CFB mode with static IV.",
    },
    "AES-CFB8": {
        "enc": aes_cfb8_encrypt,
        "dec": aes_cfb8_decrypt,
        "status": "deprecated",
        "key_bits": 128,
        "block_bits": 128,
        "issue": "Decrepit unauthenticated CFB8 mode with static IV.",
    },
    "AES-OFB": {
        "enc": aes_ofb_encrypt,
        "dec": aes_ofb_decrypt,
        "status": "deprecated",
        "key_bits": 128,
        "block_bits": 128,
        "issue": "Decrepit unauthenticated OFB mode with static IV.",
    },
    "AES-CBC-UNAUTH": {
        "enc": aes_cbc_unauthenticated_encrypt,
        "dec": aes_cbc_unauthenticated_decrypt,
        "status": "deprecated",
        "key_bits": 128,
        "block_bits": 128,
        "issue": "Unauthenticated AES-CBC (no HMAC/AEAD) with hardcoded key & static IV.",
    },
}


def run_legacy_symmetric_demo(algorithm: str, plaintext: str) -> dict[str, Any]:
    """Encrypt and decrypt a UTF-8 string using a registered legacy algorithm."""
    if algorithm not in LEGACY_SYMMETRIC_REGISTRY:
        raise ValueError(f"Unsupported legacy cipher: {algorithm}")
    meta = LEGACY_SYMMETRIC_REGISTRY[algorithm]
    raw = plaintext.encode("utf-8")
    ct = meta["enc"](raw)
    pt = meta["dec"](ct).decode("utf-8")
    return {
        "algorithm": algorithm,
        "classification": meta["status"],
        "key_bits": meta["key_bits"],
        "block_bits": meta["block_bits"],
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        "ciphertext_bytes": len(ct),
        "roundtrip_ok": pt == plaintext,
        "recovered_plaintext": pt,
        "issue": meta["issue"],
        "anti_patterns": ["hardcoded_key", "static_iv_or_ecb", "no_aead_authentication"],
    }
