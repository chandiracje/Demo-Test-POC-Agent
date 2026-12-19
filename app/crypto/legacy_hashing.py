"""TESTBED ONLY — Broken/deprecated hash functions and weak password KDFs.

Covers MD4, MD5 (digest and unsalted password hash), SHA-1 (digest and low-iteration
PBKDF2-HMAC-SHA1 with short hardcoded salt), and RIPEMD-160.
"""

from __future__ import annotations

import hashlib
from typing import Any

from Crypto.Hash import MD4, RIPEMD160

from app.crypto.legacy_symmetric import SHORT_HARDCODED_SALT


def md4_digest(data: bytes) -> str:
    """Compute MD4 hex digest via pycryptodome (broken; disabled in OpenSSL 3 default)."""
    h = MD4.new()
    h.update(data)
    return h.hexdigest()


def md5_digest(data: bytes) -> str:
    """Compute MD5 hex digest (broken — practical collisions)."""
    return hashlib.md5(data).hexdigest()


def md5_unsalted_password_hash(password: str) -> str:
    """Compute an unsalted MD5 password hash (critically insecure)."""
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def sha1_digest(data: bytes) -> str:
    """Compute SHA-1 hex digest (broken — SHAttered collision attack)."""
    return hashlib.sha1(data).hexdigest()


def pbkdf2_sha1_weak(
    password: str,
    salt: bytes = SHORT_HARDCODED_SALT,
    iterations: int = 1000,
) -> str:
    """Weak PBKDF2-HMAC-SHA1 with low iteration count (1000) and short static salt."""
    dk = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), salt, iterations, dklen=32)
    return f"pbkdf2_sha1${iterations}${salt.hex()}${dk.hex()}"


def ripemd160_digest(data: bytes) -> str:
    """Compute RIPEMD-160 hex digest (legacy 160-bit hash)."""
    try:
        return hashlib.new("ripemd160", data).hexdigest()
    except ValueError:
        h = RIPEMD160.new()
        h.update(data)
        return h.hexdigest()


LEGACY_HASH_REGISTRY: dict[str, dict[str, Any]] = {
    "MD4": {
        "fn": lambda s: md4_digest(s.encode("utf-8")),
        "status": "broken",
        "digest_bits": 128,
        "issue": "Completely broken (collisions in milliseconds).",
    },
    "MD5": {
        "fn": lambda s: md5_digest(s.encode("utf-8")),
        "status": "broken",
        "digest_bits": 128,
        "issue": "Broken collision resistance; vulnerable to rainbow tables when unsalted.",
    },
    "MD5-UNSALTED-PASSWORD": {
        "fn": md5_unsalted_password_hash,
        "status": "broken",
        "digest_bits": 128,
        "issue": "Unsalted MD5 password storage is critically insecure.",
    },
    "SHA-1": {
        "fn": lambda s: sha1_digest(s.encode("utf-8")),
        "status": "deprecated",
        "digest_bits": 160,
        "issue": "Practical chosen-prefix collisions (SHAttered); deprecated by NIST.",
    },
    "PBKDF2-HMAC-SHA1-1000": {
        "fn": pbkdf2_sha1_weak,
        "status": "deprecated",
        "digest_bits": 256,
        "issue": "Only 1,000 iterations with short hardcoded salt (b'1234') and SHA-1.",
    },
    "RIPEMD-160": {
        "fn": lambda s: ripemd160_digest(s.encode("utf-8")),
        "status": "deprecated",
        "digest_bits": 160,
        "issue": "Legacy 160-bit digest (80-bit collision strength).",
    },
}


def run_legacy_hash_demo(algorithm: str, value: str) -> dict[str, Any]:
    if algorithm not in LEGACY_HASH_REGISTRY:
        raise ValueError(f"Unsupported legacy hash/KDF: {algorithm}")
    meta = LEGACY_HASH_REGISTRY[algorithm]
    digest = meta["fn"](value)
    return {
        "algorithm": algorithm,
        "classification": meta["status"],
        "digest_bits": meta["digest_bits"],
        "output": digest,
        "issue": meta["issue"],
    }
