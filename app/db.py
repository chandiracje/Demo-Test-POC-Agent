"""SQLite database layer with intentional blast-radius traps for PQC migration testing.

NOTE: SQLite does not enforce VARCHAR(N) lengths by default, so trap columns declare
BOTH tight VARCHAR(N) column definitions (for AST/schema scanners) AND explicit
CHECK(length(col) <= N) constraints (so naive inserts genuinely fail at runtime).
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.crypto.current_symmetric import (
    argon2id_hash_password,
    pbkdf2_sha256_hash_password,
)
from app.crypto.legacy_hashing import md5_unsalted_password_hash, pbkdf2_sha1_weak
from app.crypto.legacy_symmetric import run_legacy_symmetric_demo

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "vaultlab.db"


def get_db_path() -> Path:
    env_path = os.environ.get("VAULTLAB_DB_PATH")
    return Path(env_path) if env_path else DEFAULT_DB_PATH


def get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    path = db_path or get_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def init_db(db_path: Path | None = None) -> None:
    """Create schema (including intentional short-column traps) and seed demo records."""
    conn = get_connection(db_path)
    cur = conn.cursor()

    cur.executescript(
        """
        -- INTENTIONAL BLAST-RADIUS TRAP: public_key limited to 128 chars
        CREATE TABLE IF NOT EXISTS legacy_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_name VARCHAR(64) NOT NULL,
            algorithm VARCHAR(64) NOT NULL,
            public_key VARCHAR(128) NOT NULL CHECK (length(public_key) <= 128),
            fingerprint VARCHAR(64) NOT NULL,
            created_at TEXT NOT NULL
        );

        -- INTENTIONAL BLAST-RADIUS TRAP: signature limited to 128 chars
        CREATE TABLE IF NOT EXISTS legacy_signatures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            label VARCHAR(64) NOT NULL,
            algorithm VARCHAR(64) NOT NULL,
            payload_hash VARCHAR(64) NOT NULL,
            signature VARCHAR(128) NOT NULL CHECK (length(signature) <= 128),
            created_at TEXT NOT NULL
        );

        -- INTENTIONAL BLAST-RADIUS TRAP: session_token limited to 256 chars
        CREATE TABLE IF NOT EXISTS legacy_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username VARCHAR(64) NOT NULL,
            token_type VARCHAR(32) NOT NULL,
            session_token VARCHAR(256) NOT NULL CHECK (length(session_token) <= 256),
            created_at TEXT NOT NULL
        );

        -- MIGRATION-READY TARGET: expanded storage supporting dual classical + PQC verification
        CREATE TABLE IF NOT EXISTS dual_signatures_expanded (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            label VARCHAR(64) NOT NULL,
            payload_hash VARCHAR(64) NOT NULL,
            classical_alg VARCHAR(64) NOT NULL,
            pqc_alg VARCHAR(64) NOT NULL,
            classical_sig TEXT NOT NULL,
            pqc_sig TEXT NOT NULL,
            verification_mode VARCHAR(32) NOT NULL DEFAULT 'dual_required',
            total_bytes INTEGER NOT NULL,
            verified INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            role TEXT NOT NULL,
            hash_scheme TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            classification TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vault_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            algorithm TEXT NOT NULL,
            classification TEXT NOT NULL,
            ciphertext_b64 TEXT NOT NULL,
            nonce_or_iv TEXT,
            notes TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            algorithm TEXT,
            status TEXT NOT NULL,
            details TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )

    # Seed users only once
    existing_users = cur.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if existing_users == 0:
        now = _utc_now()
        demo_users = [
            (
                "legacy_md5_admin",
                "Legacy Ops",
                "MD5-UNSALTED",
                md5_unsalted_password_hash("VaultLab123!"),
                "broken",
                now,
            ),
            (
                "legacy_sha1_user",
                "Branch Auditor",
                "PBKDF2-HMAC-SHA1-1000",
                pbkdf2_sha1_weak("VaultLab123!"),
                "deprecated",
                now,
            ),
            (
                "sec_pbkdf2_user",
                "Security Analyst",
                "PBKDF2-HMAC-SHA256-600k",
                pbkdf2_sha256_hash_password("VaultLab123!", iterations=100_000),
                "current",
                now,
            ),
            (
                "pqc_architect",
                "Principal Architect",
                "Argon2id",
                argon2id_hash_password("VaultLab123!"),
                "current",
                now,
            ),
        ]
        cur.executemany(
            """
            INSERT INTO users (username, role, hash_scheme, password_hash, classification, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            demo_users,
        )

    existing_keys = cur.execute("SELECT COUNT(*) FROM legacy_keys").fetchone()[0]
    if existing_keys == 0:
        now = _utc_now()
        cur.execute(
            """
            INSERT INTO legacy_keys (key_name, algorithm, public_key, fingerprint, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "legacy-jwt-signer-ed25519",
                "Ed25519",
                "bXktY29tcGFjdC1lZDI1NTE5LXB1YmxpYy1rZXktMzJi",
                "ed25519:4f8a91c3d2e0b771",
                now,
            ),
        )
        cur.execute(
            """
            INSERT INTO legacy_signatures (label, algorithm, payload_hash, signature, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "legacy-auth-sig-001",
                "Ed25519",
                "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e",
                "Q29tcGFjdEVkMjU1MTlTaWduYXR1cmU2NEJ5dGVzRXhhbXBsZVN0dWJGb3JMZWdhY3lUcmFwVGFibGU=",
                now,
            ),
        )

    existing_vault = cur.execute("SELECT COUNT(*) FROM vault_items").fetchone()[0]
    if existing_vault == 0:
        now = _utc_now()
        des_sample = run_legacy_symmetric_demo("DES-ECB", "ACCT-4402-9910-LEGACY")
        rc4_sample = run_legacy_symmetric_demo("RC4", "SWIFT-MSG-LEGACY-TESTBED")
        cur.executemany(
            """
            INSERT INTO vault_items (title, algorithm, classification, ciphertext_b64, nonce_or_iv, notes, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "Legacy Settlement Batch #104",
                    "DES-ECB",
                    "broken",
                    des_sample["ciphertext_b64"],
                    "none (ECB)",
                    "Seeded fixture demonstrating 56-bit DES + ECB anti-pattern.",
                    now,
                ),
                (
                    "Archive Wire Memo #88",
                    "RC4",
                    "broken",
                    rc4_sample["ciphertext_b64"],
                    "none (stream)",
                    "Seeded fixture demonstrating broken RC4/ARC4 cipher.",
                    now,
                ),
            ],
        )

    existing_audit = cur.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
    if existing_audit == 0:
        log_event(
            category="startup",
            severity="warning",
            algorithm="TESTBED",
            status="initialized",
            details="VaultLab-CryptoTestbed initialized with legacy/current/PQC fixtures and short-column traps.",
            conn=conn,
        )

    conn.commit()
    conn.close()


def log_event(
    category: str,
    severity: str,
    status: str,
    details: str,
    algorithm: str | None = None,
    conn: sqlite3.Connection | None = None,
) -> None:
    own_conn = conn is None
    c = conn or get_connection()
    c.execute(
        """
        INSERT INTO audit_logs (category, severity, algorithm, status, details, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (category, severity, algorithm, status, details, _utc_now()),
    )
    if own_conn:
        c.commit()
        c.close()


def fetch_all(query: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    conn = get_connection()
    rows = [dict(r) for r in conn.execute(query, params).fetchall()]
    conn.close()
    return rows
