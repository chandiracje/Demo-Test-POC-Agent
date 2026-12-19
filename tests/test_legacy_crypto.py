"""Tests for intentionally insecure legacy cryptography fixtures."""

from __future__ import annotations

import pytest

from app.crypto.legacy_asymmetric import (
    dh_1024_exchange,
    dsa_1024_sign,
    dsa_1024_verify,
    generate_dsa_1024,
    generate_rsa_1024,
    rsa_1024_decrypt,
    rsa_1024_encrypt,
    rsa_1024_sign,
    rsa_1024_verify,
)
from app.crypto.legacy_hashing import (
    LEGACY_HASH_REGISTRY,
    md4_digest,
    md5_digest,
    md5_unsalted_password_hash,
    pbkdf2_sha1_weak,
    ripemd160_digest,
    sha1_digest,
)
from app.crypto.legacy_symmetric import (
    LEGACY_SYMMETRIC_REGISTRY,
    generate_weak_session_token,
    run_legacy_symmetric_demo,
)


@pytest.mark.parametrize("algorithm", list(LEGACY_SYMMETRIC_REGISTRY.keys()))
def test_all_legacy_symmetric_ciphers_roundtrip(algorithm: str) -> None:
    plaintext = "VaultLab-Legacy-Symmetric-Test-Payload-12345"
    result = run_legacy_symmetric_demo(algorithm, plaintext)
    assert result["roundtrip_ok"] is True
    assert result["recovered_plaintext"] == plaintext
    assert result["ciphertext_bytes"] > 0


def test_weak_prng_token() -> None:
    tok = generate_weak_session_token(20)
    assert len(tok) == 20
    assert tok.isalnum()


def test_legacy_hashes_and_kdfs() -> None:
    assert len(md4_digest(b"vaultlab")) == 32
    assert len(md5_digest(b"vaultlab")) == 32
    assert md5_unsalted_password_hash("secret") == md5_digest(b"secret")
    assert len(sha1_digest(b"vaultlab")) == 40
    assert pbkdf2_sha1_weak("secret").startswith("pbkdf2_sha1$1000$")
    assert len(ripemd160_digest(b"vaultlab")) == 40
    assert set(LEGACY_HASH_REGISTRY.keys()) >= {
        "MD4",
        "MD5",
        "MD5-UNSALTED-PASSWORD",
        "SHA-1",
        "PBKDF2-HMAC-SHA1-1000",
        "RIPEMD-160",
    }


def test_legacy_rsa_1024() -> None:
    priv = generate_rsa_1024()
    pub = priv.public_key()
    assert priv.key_size == 1024
    ct = rsa_1024_encrypt(pub, b"legacy-rsa-data")
    assert rsa_1024_decrypt(priv, ct) == b"legacy-rsa-data"
    sig = rsa_1024_sign(priv, b"legacy-msg")
    assert rsa_1024_verify(pub, b"legacy-msg", sig) is True
    assert rsa_1024_verify(pub, b"tampered", sig) is False


def test_legacy_dsa_1024() -> None:
    priv = generate_dsa_1024()
    pub = priv.public_key()
    assert priv.key_size == 1024
    sig = dsa_1024_sign(priv, b"legacy-dsa-msg")
    assert dsa_1024_verify(pub, b"legacy-dsa-msg", sig) is True
    assert dsa_1024_verify(pub, b"other-msg", sig) is False


def test_legacy_dh_1024() -> None:
    res = dh_1024_exchange(use_generated_params=False)
    assert res["key_bits"] == 1024
    assert res["secrets_match"] is True
