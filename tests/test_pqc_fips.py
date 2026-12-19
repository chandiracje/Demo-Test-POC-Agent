"""Tests for FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), and hybrids."""

from __future__ import annotations

import base64

import pytest

from app.crypto.pqc_fips import (
    get_pqc_size_catalog,
    run_kem_demo,
    run_signature_demo,
)
from app.crypto.pqc_hybrid import (
    dual_sign,
    dual_verify,
    generate_dual_signer_keypair,
    hybrid_x25519_mlkem768_exchange,
)


@pytest.mark.parametrize(
    ("alg", "pk_len", "ct_len", "ss_len"),
    [
        ("ML-KEM-512", 800, 768, 32),
        ("ML-KEM-768", 1184, 1088, 32),
        ("ML-KEM-1024", 1568, 1568, 32),
    ],
)
def test_fips_203_ml_kem(alg: str, pk_len: int, ct_len: int, ss_len: int) -> None:
    res = run_kem_demo(alg)
    assert res["secrets_match"] is True
    assert res["public_key_bytes"] == pk_len
    assert res["ciphertext_bytes"] == ct_len
    assert res["shared_secret_bytes"] == ss_len


@pytest.mark.parametrize(
    ("alg", "pk_len", "sig_len"),
    [
        ("ML-DSA-44", 1312, 2420),
        ("ML-DSA-65", 1952, 3309),
        ("ML-DSA-87", 2592, 4627),
    ],
)
def test_fips_204_ml_dsa(alg: str, pk_len: int, sig_len: int) -> None:
    res = run_signature_demo(alg, "FIPS 204 test message")
    assert res["verified"] is True
    assert res["public_key_bytes"] == pk_len
    assert res["signature_bytes"] == sig_len


@pytest.mark.parametrize(
    ("alg", "sig_len"),
    [
        ("SLH-DSA-SHA2-128f", 17088),
        ("SLH-DSA-SHAKE-128f", 17088),
        ("SLH-DSA-SHA2-128s", 7856),
    ],
)
def test_fips_205_slh_dsa_runtime(alg: str, sig_len: int) -> None:
    res = run_signature_demo(alg, "FIPS 205 runtime check")
    assert res["verified"] is True
    assert res["signature_bytes"] == sig_len


def test_fips_205_catalog_sizes() -> None:
    by_name = {c["algorithm"]: c for c in get_pqc_size_catalog()}
    assert by_name["SLH-DSA-SHA2-128s"]["artifact_bytes"] == 7856
    assert by_name["SLH-DSA-SHA2-128f"]["artifact_bytes"] == 17088
    assert by_name["SLH-DSA-SHA2-192s"]["artifact_bytes"] == 16224
    assert by_name["SLH-DSA-SHA2-256s"]["artifact_bytes"] == 29792


def test_hybrid_x25519_mlkem768() -> None:
    res = hybrid_x25519_mlkem768_exchange()
    assert res["secrets_match"] is True
    assert res["derived_key_bytes"] == 32
    assert res["classical_public_key_bytes"] == 32
    assert res["pqc_public_key_bytes"] == 1184


def test_dual_signature_fail_closed() -> None:
    msg = b"Dual verification integrity payload"
    kp = generate_dual_signer_keypair()
    env = dual_sign(kp, msg)
    ok = dual_verify(env, msg)
    assert ok["classical_verified"] is True
    assert ok["pqc_verified"] is True
    assert ok["dual_verified"] is True

    # Tamper PQC half -> must fail closed
    tampered_pqc = dict(env)
    raw = bytearray(base64.b64decode(env["pqc_sig_b64"]))
    raw[0] ^= 0xFF
    tampered_pqc["pqc_sig_b64"] = base64.b64encode(bytes(raw)).decode("ascii")
    res_bad = dual_verify(tampered_pqc, msg)
    assert res_bad["classical_verified"] is True
    assert res_bad["pqc_verified"] is False
    assert res_bad["dual_verified"] is False
