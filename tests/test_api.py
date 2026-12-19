"""End-to-end FastAPI TestClient tests including blast-radius traps."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.db import get_connection, init_db
from app.main import TESTBED_BANNER, app


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_vaultlab.db"
    monkeypatch.setenv("VAULTLAB_DB_PATH", str(db_file))
    init_db(db_file)
    with TestClient(app) as tc:
        yield tc


@pytest.mark.parametrize("path", ["/", "/login", "/vault", "/keys", "/network", "/lab", "/audit"])
def test_html_pages_and_banner(client: TestClient, path: str) -> None:
    res = client.get(path)
    assert res.status_code == 200
    assert TESTBED_BANNER in res.text


def test_overview_and_crypto_endpoints(client: TestClient) -> None:
    assert client.get("/api/overview").status_code == 200

    r_leg = client.post("/api/crypto/legacy/symmetric", json={"algorithm": "DES-ECB", "plaintext": "hello"})
    assert r_leg.status_code == 200 and r_leg.json()["roundtrip_ok"] is True

    r_cur = client.post("/api/crypto/current/symmetric", json={"algorithm": "AES-256-GCM", "plaintext": "hello"})
    assert r_cur.status_code == 200 and r_cur.json()["roundtrip_ok"] is True

    r_hash = client.post("/api/crypto/legacy/hash", json={"algorithm": "MD4", "value": "abc"})
    assert r_hash.status_code == 200 and len(r_hash.json()["output"]) == 32

    r_kem = client.post("/api/pqc/kem?algorithm=ML-KEM-768")
    assert r_kem.status_code == 200 and r_kem.json()["secrets_match"] is True


def test_auth_login_and_weak_token(client: TestClient) -> None:
    r = client.post("/api/auth/login", json={"username": "legacy_md5_admin", "password": "VaultLab123!"})
    assert r.status_code == 200
    assert r.json()["session_token_type"] == "weak_random_randint"

    r2 = client.post("/api/auth/login", json={"username": "pqc_architect", "password": "VaultLab123!"})
    assert r2.status_code == 200
    assert r2.json()["session_token_type"] == "ed25519_legacy_jwt"

    assert client.post("/api/auth/weak-token").status_code == 200


def test_blast_radius_traps_and_migration_path(client: TestClient) -> None:
    # Ed25519 (64 B) fits inside legacy 128-char signature trap
    r_ok = client.post("/api/traps/store-signature", json={"algorithm": "Ed25519", "label": "ok-ed"})
    assert r_ok.status_code == 200 and r_ok.json()["stored"] is True

    # ML-DSA-65 (3,309 B) fails validation against 128-char trap
    r_mldsa = client.post("/api/traps/store-signature", json={"algorithm": "ML-DSA-65", "label": "fail-mldsa"})
    assert r_mldsa.status_code == 422
    assert r_mldsa.json()["raw_signature_bytes"] == 3309

    # SLH-DSA-SHA2-128s (7,856 B) fails validation against 128-char trap
    r_slh = client.post("/api/traps/store-signature", json={"algorithm": "SLH-DSA-SHA2-128s", "label": "fail-slh"})
    assert r_slh.status_code == 422
    assert r_slh.json()["raw_signature_bytes"] == 7856

    # Expanded dual-verification table succeeds
    r_mig = client.post("/api/traps/store-signature-migrated", json={"algorithm": "ML-DSA-65", "label": "migrated-1"})
    assert r_mig.status_code == 200
    assert r_mig.json()["stored"] is True and r_mig.json()["dual_verified"] is True

    # Legacy compact JWT rejects ML-DSA-65
    r_jwt_bad = client.post("/api/traps/verify-legacy-jwt", json={"algorithm": "ML-DSA-65"})
    assert r_jwt_bad.status_code == 200 and r_jwt_bad.json()["accepted"] is False

    # Legacy public_key trap rejects ML-KEM-768
    r_key_bad = client.post("/api/traps/store-key", json={"algorithm": "ML-KEM-768", "key_name": "fail-kem"})
    assert r_key_bad.status_code == 422 and r_key_bad.json()["stored"] is False


def test_sqlite_check_constraint_enforces_trap(tmp_path: Path) -> None:
    db_file = tmp_path / "constraint_check.db"
    init_db(db_file)
    conn = get_connection(db_file)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO legacy_signatures (label, algorithm, payload_hash, signature, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            ("overflow", "ML-DSA-65", "00" * 32, "A" * 500, "2026-01-01T00:00:00Z"),
        )
    conn.close()
