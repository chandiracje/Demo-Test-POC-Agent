"""Tests for current classical (quantum-vulnerable asymmetric) cryptography & TLS."""

from __future__ import annotations

import ssl

import pytest

from app.crypto.current_asymmetric import (
    dh_2048_exchange,
    ecdh_p256_exchange,
    ecdsa_sign,
    ecdsa_verify,
    ed25519_sign,
    ed25519_verify,
    generate_ecdsa_p256,
    generate_ecdsa_p384,
    generate_ed25519,
    generate_rsa_key,
    rsa_oaep_decrypt,
    rsa_oaep_encrypt,
    rsa_pkcs1v15_sign,
    rsa_pkcs1v15_verify,
    rsa_pss_sign,
    rsa_pss_verify,
    x25519_exchange,
)
from app.crypto.current_symmetric import (
    aes_128_cbc_hmac_encrypt,
    aes_128_gcm_encrypt,
    aes_256_cbc_hmac_encrypt,
    aes_256_gcm_encrypt,
    aes_cbc_hmac_decrypt,
    aes_gcm_decrypt,
    argon2id_hash_password,
    argon2id_verify_password,
    pbkdf2_sha256_hash_password,
    pbkdf2_sha256_verify_password,
    sha256_digest,
    sha384_digest,
)
from app.crypto.tls_transport import build_current_ssl_context, inspect_ssl_context


def test_aes_gcm_128_and_256() -> None:
    for fn in (aes_128_gcm_encrypt, aes_256_gcm_encrypt):
        key, nonce, ct = fn(b"secret-payload", aad=b"hdr")
        assert aes_gcm_decrypt(nonce, ct, key, aad=b"hdr") == b"secret-payload"
        with pytest.raises(Exception):
            aes_gcm_decrypt(nonce, ct, key, aad=b"wrong-hdr")


def test_aes_cbc_hmac_128_and_256() -> None:
    for fn in (aes_128_cbc_hmac_encrypt, aes_256_cbc_hmac_encrypt):
        ek, mk, iv, ct, mac = fn(b"authenticated-cbc")
        assert aes_cbc_hmac_decrypt(iv, ct, mac, ek, mk) == b"authenticated-cbc"
        tampered = bytes([ct[0] ^ 0xFF]) + ct[1:]
        with pytest.raises(ValueError, match="HMAC"):
            aes_cbc_hmac_decrypt(iv, tampered, mac, ek, mk)


def test_current_hashes_and_kdfs() -> None:
    assert len(sha256_digest(b"vaultlab")) == 64
    assert len(sha384_digest(b"vaultlab")) == 96
    h_argon = argon2id_hash_password("StrongPass!2026")
    assert h_argon.startswith("$argon2id$")
    assert argon2id_verify_password(h_argon, "StrongPass!2026") is True
    assert argon2id_verify_password(h_argon, "WrongPass") is False

    h_pbkdf2 = pbkdf2_sha256_hash_password("StrongPass!2026", iterations=50_000)
    assert pbkdf2_sha256_verify_password(h_pbkdf2, "StrongPass!2026") is True
    assert pbkdf2_sha256_verify_password(h_pbkdf2, "WrongPass") is False


@pytest.mark.parametrize("key_size", [2048, 3072])
def test_rsa_current(key_size: int) -> None:
    priv = generate_rsa_key(key_size)
    pub = priv.public_key()
    ct = rsa_oaep_encrypt(pub, b"oaep-secret")
    assert rsa_oaep_decrypt(priv, ct) == b"oaep-secret"
    sig_pss = rsa_pss_sign(priv, b"doc")
    assert rsa_pss_verify(pub, b"doc", sig_pss) is True
    sig_pkcs = rsa_pkcs1v15_sign(priv, b"doc")
    assert rsa_pkcs1v15_verify(pub, b"doc", sig_pkcs) is True


def test_ecc_and_dh_2048() -> None:
    for gen in (generate_ecdsa_p256, generate_ecdsa_p384):
        priv = gen()
        sig = ecdsa_sign(priv, b"ecdsa-msg")
        assert ecdsa_verify(priv.public_key(), b"ecdsa-msg", sig) is True

    _, ss_x, dk_x = x25519_exchange()
    assert len(ss_x) == 32 and len(dk_x) == 32

    _, ss_p, dk_p = ecdh_p256_exchange()
    assert len(ss_p) == 32 and len(dk_p) == 32

    ed = generate_ed25519()
    ed_sig = ed25519_sign(ed, b"ed-msg")
    assert len(ed_sig) == 64
    assert ed25519_verify(ed.public_key(), b"ed-msg", ed_sig) is True

    dh_res = dh_2048_exchange(use_generated_params=False)
    assert dh_res["key_bits"] == 2048 and dh_res["secrets_match"] is True


def test_tls_transport_context() -> None:
    ctx_fb = build_current_ssl_context(allow_tls12_fallback=True)
    assert ctx_fb.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx_fb.maximum_version == ssl.TLSVersion.TLSv1_3
    assert bool(ctx_fb.options & ssl.OP_NO_COMPRESSION)

    ctx_strict = build_current_ssl_context(allow_tls12_fallback=False)
    assert ctx_strict.minimum_version == ssl.TLSVersion.TLSv1_3

    info = inspect_ssl_context(allow_tls12_fallback=True)
    assert info["legacy_protocols_disabled"] is True
    for name in info["tls12_fallback_cipher_suites"]:
        assert "CBC" not in name and "RC4" not in name and "DES" not in name
