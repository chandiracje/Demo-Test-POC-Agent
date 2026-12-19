"""VaultLab-CryptoTestbed FastAPI application.

TESTBED ONLY — Contains intentionally insecure legacy cryptography alongside
current classical and NIST FIPS 203/204/205 post-quantum standards.
"""

from __future__ import annotations

import base64
import hashlib
import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from app.crypto.current_asymmetric import run_current_asymmetric_demo
from app.crypto.current_symmetric import (
    argon2id_verify_password,
    pbkdf2_sha256_verify_password,
    run_current_hash_demo,
    run_current_symmetric_demo,
)
from app.crypto.legacy_asymmetric import run_legacy_asymmetric_demo
from app.crypto.legacy_hashing import (
    LEGACY_HASH_REGISTRY,
    md5_unsalted_password_hash,
    pbkdf2_sha1_weak,
    run_legacy_hash_demo,
)
from app.crypto.legacy_symmetric import (
    LEGACY_SYMMETRIC_REGISTRY,
    generate_weak_session_token,
    run_legacy_symmetric_demo,
)
from app.crypto.network_configs import audit_all_network_configs
from app.crypto.pqc_fips import (
    KEM_SCHEMES,
    SIG_SCHEMES,
    benchmark_all_pqc,
    get_pqc_size_catalog,
    run_kem_demo,
    run_signature_demo,
)
from app.crypto.pqc_hybrid import (
    hybrid_x25519_mlkem768_exchange,
    run_dual_signature_demo,
)
from app.crypto.tls_transport import inspect_ssl_context
from app.db import fetch_all, get_connection, init_db, log_event
from app.models import (
    LEGACY_PUBLIC_KEY_MAX_LEN,
    LEGACY_SESSION_TOKEN_MAX_LEN,
    LEGACY_SIGNATURE_MAX_LEN,
    AsymmetricDemoRequest,
    HashDemoRequest,
    LegacyKeyCreate,
    LegacySignatureCreate,
    LoginRequest,
    PQCSignRequest,
    SymmetricDemoRequest,
    TrapKeyTestRequest,
    TrapSignatureTestRequest,
    build_legacy_ed25519_jwt,
    verify_legacy_compact_jwt_stub,
)

BASE_DIR = Path(__file__).resolve().parent
TESTBED_BANNER = "TESTBED ONLY — Contains intentionally insecure legacy cryptography for scanner testing."


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="VaultLab-CryptoTestbed",
    description=TESTBED_BANNER,
    version="1.0.0",
    lifespan=lifespan,
)

app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def _render(request: Request, template_name: str, page: str, **context: Any) -> HTMLResponse:
    ctx = {
        "request": request,
        "page": page,
        "banner_text": TESTBED_BANNER,
        **context,
    }
    return templates.TemplateResponse(request, template_name, ctx)


# ==============================================================================
# HTML Portal Routes
# ==============================================================================
@app.get("/", response_class=HTMLResponse)
def page_dashboard(request: Request):
    overview = api_overview()
    recent_audit = fetch_all("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 6")
    return _render(
        request,
        "dashboard.html",
        page="dashboard",
        overview=overview,
        recent_audit=recent_audit,
    )


@app.get("/login", response_class=HTMLResponse)
def page_login(request: Request):
    users = fetch_all(
        "SELECT username, role, hash_scheme, classification FROM users ORDER BY id ASC"
    )
    return _render(request, "login.html", page="login", users=users)


@app.get("/vault", response_class=HTMLResponse)
def page_vault(request: Request):
    vault_items = fetch_all("SELECT * FROM vault_items ORDER BY id DESC LIMIT 25")
    return _render(
        request,
        "vault.html",
        page="vault",
        legacy_ciphers=list(LEGACY_SYMMETRIC_REGISTRY.keys()),
        legacy_hashes=list(LEGACY_HASH_REGISTRY.keys()),
        current_ciphers=[
            "AES-128-GCM",
            "AES-256-GCM",
            "AES-128-CBC-HMAC-SHA256",
            "AES-256-CBC-HMAC-SHA256",
        ],
        current_hashes=["SHA-256", "SHA-384", "Argon2id", "PBKDF2-HMAC-SHA256"],
        vault_items=vault_items,
    )


@app.get("/keys", response_class=HTMLResponse)
def page_keys(request: Request):
    legacy_keys = fetch_all("SELECT * FROM legacy_keys ORDER BY id DESC LIMIT 20")
    legacy_sigs = fetch_all("SELECT * FROM legacy_signatures ORDER BY id DESC LIMIT 20")
    expanded_sigs = fetch_all(
        "SELECT id, label, classical_alg, pqc_alg, verification_mode, total_bytes, verified, created_at "
        "FROM dual_signatures_expanded ORDER BY id DESC LIMIT 20"
    )
    return _render(
        request,
        "keys.html",
        page="keys",
        legacy_keys=legacy_keys,
        legacy_sigs=legacy_sigs,
        expanded_sigs=expanded_sigs,
        limits={
            "public_key": LEGACY_PUBLIC_KEY_MAX_LEN,
            "signature": LEGACY_SIGNATURE_MAX_LEN,
            "session_token": LEGACY_SESSION_TOKEN_MAX_LEN,
        },
    )


@app.get("/network", response_class=HTMLResponse)
def page_network(request: Request):
    audit = audit_all_network_configs()
    tls_ctx = inspect_ssl_context(allow_tls12_fallback=True)
    return _render(
        request,
        "network.html",
        page="network",
        net_audit=audit,
        tls_ctx=tls_ctx,
    )


@app.get("/lab", response_class=HTMLResponse)
def page_lab(request: Request):
    catalog = get_pqc_size_catalog()
    return _render(
        request,
        "lab.html",
        page="lab",
        kem_names=list(KEM_SCHEMES.keys()),
        sig_names=list(SIG_SCHEMES.keys()),
        catalog=catalog,
    )


@app.get("/audit", response_class=HTMLResponse)
def page_audit(request: Request, severity: str | None = Query(default=None)):
    if severity and severity != "all":
        logs = fetch_all(
            "SELECT * FROM audit_logs WHERE severity = ? ORDER BY id DESC LIMIT 150",
            (severity,),
        )
    else:
        logs = fetch_all("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 150")
    return _render(
        request,
        "audit.html",
        page="audit",
        logs=logs,
        selected_severity=severity or "all",
    )


# ==============================================================================
# Overview & Audit APIs
# ==============================================================================
@app.get("/api/overview")
def api_overview() -> dict[str, Any]:
    net = audit_all_network_configs()
    vault_count = fetch_all("SELECT COUNT(*) AS c FROM vault_items")[0]["c"]
    legacy_key_count = fetch_all("SELECT COUNT(*) AS c FROM legacy_keys")[0]["c"]
    legacy_sig_count = fetch_all("SELECT COUNT(*) AS c FROM legacy_signatures")[0]["c"]
    expanded_sig_count = fetch_all("SELECT COUNT(*) AS c FROM dual_signatures_expanded")[0]["c"]
    audit_count = fetch_all("SELECT COUNT(*) AS c FROM audit_logs")[0]["c"]
    return {
        "name": "VaultLab-CryptoTestbed",
        "banner": TESTBED_BANNER,
        "counts": {
            "legacy_symmetric_ciphers": len(LEGACY_SYMMETRIC_REGISTRY),
            "legacy_hashes_kdfs": len(LEGACY_HASH_REGISTRY),
            "legacy_asymmetric": 3,
            "current_symmetric_and_kdf": 8,
            "current_asymmetric_quantum_vulnerable": 7,
            "pqc_fips_schemes": len(KEM_SCHEMES) + len(SIG_SCHEMES),
            "hybrid_wrappers": 2,
            "network_findings": net["counts"],
            "vault_items": vault_count,
            "legacy_keys": legacy_key_count,
            "legacy_signatures": legacy_sig_count,
            "expanded_dual_signatures": expanded_sig_count,
            "audit_events": audit_count,
        },
        "trap_limits": {
            "legacy_public_key_varchar": LEGACY_PUBLIC_KEY_MAX_LEN,
            "legacy_signature_varchar": LEGACY_SIGNATURE_MAX_LEN,
            "legacy_session_token_varchar": LEGACY_SESSION_TOKEN_MAX_LEN,
        },
    }


@app.get("/api/vault")
def api_vault() -> list[dict[str, Any]]:
    return fetch_all("SELECT * FROM vault_items ORDER BY id DESC LIMIT 100")


@app.get("/api/audit")
def api_audit(severity: str | None = None) -> list[dict[str, Any]]:
    if severity:
        return fetch_all(
            "SELECT * FROM audit_logs WHERE severity = ? ORDER BY id DESC LIMIT 200",
            (severity,),
        )
    return fetch_all("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200")


# ==============================================================================
# Auth & Weak PRNG Demo APIs
# ==============================================================================
@app.post("/api/auth/login")
def api_login(body: LoginRequest):
    rows = fetch_all("SELECT * FROM users WHERE username = ?", (body.username,))
    if not rows:
        raise HTTPException(status_code=401, detail="Unknown demo user")
    user = rows[0]
    scheme = user["hash_scheme"]
    stored = user["password_hash"]

    ok = False
    if scheme == "MD5-UNSALTED":
        ok = md5_unsalted_password_hash(body.password) == stored
    elif scheme == "PBKDF2-HMAC-SHA1-1000":
        ok = pbkdf2_sha1_weak(body.password) == stored
    elif scheme == "PBKDF2-HMAC-SHA256-600k":
        ok = pbkdf2_sha256_verify_password(stored, body.password)
    elif scheme == "Argon2id":
        ok = argon2id_verify_password(stored, body.password)

    if not ok:
        log_event("auth", "warning", "failed", f"Failed login for {body.username}", scheme)
        raise HTTPException(status_code=401, detail="Invalid credentials (try VaultLab123!)")

    if scheme in ("MD5-UNSALTED", "PBKDF2-HMAC-SHA1-1000"):
        token = generate_weak_session_token(24)
        token_type = "weak_random_randint"
    else:
        token = build_legacy_ed25519_jwt(body.username)["token"]
        token_type = "ed25519_legacy_jwt"

    conn = get_connection()
    conn.execute(
        "INSERT INTO legacy_sessions (username, token_type, session_token, created_at) "
        "VALUES (?, ?, ?, datetime('now'))",
        (body.username, token_type, token),
    )
    conn.commit()
    conn.close()

    log_event(
        "auth",
        "warning" if user["classification"] in ("broken", "deprecated") else "info",
        "authenticated",
        f"Demo login succeeded for {body.username} using {scheme} -> {token_type}.",
        scheme,
    )
    return {
        "authenticated": True,
        "username": body.username,
        "role": user["role"],
        "hash_scheme": scheme,
        "classification": user["classification"],
        "session_token_type": token_type,
        "session_token_length": len(token),
        "session_token_preview": token[:48] + ("..." if len(token) > 48 else ""),
    }


@app.post("/api/auth/weak-token")
def api_weak_token():
    token = generate_weak_session_token(24)
    log_event(
        "prng",
        "critical",
        "generated",
        "Generated predictable session token using random.randint().",
        "random.randint",
    )
    return {
        "token": token,
        "generator": "random.randint",
        "classification": "broken",
        "issue": "Mersenne Twister PRNG is predictable and unsuitable for security tokens.",
    }


# ==============================================================================
# Legacy & Current Crypto Demo APIs
# ==============================================================================
@app.post("/api/crypto/legacy/symmetric")
def api_legacy_symmetric(body: SymmetricDemoRequest):
    try:
        result = run_legacy_symmetric_demo(body.algorithm, body.plaintext)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if body.save_to_vault:
        conn = get_connection()
        conn.execute(
            "INSERT INTO vault_items (title, algorithm, classification, ciphertext_b64, nonce_or_iv, notes, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, datetime('now'))",
            (
                body.title,
                body.algorithm,
                result["classification"],
                result["ciphertext_b64"],
                "static/none (legacy)",
                result["issue"],
            ),
        )
        conn.commit()
        conn.close()

    log_event(
        "crypto",
        "critical" if result["classification"] == "broken" else "warning",
        "ok",
        f"Legacy symmetric demo executed: {body.algorithm}",
        body.algorithm,
    )
    return result


@app.post("/api/crypto/legacy/hash")
def api_legacy_hash(body: HashDemoRequest):
    try:
        result = run_legacy_hash_demo(body.algorithm, body.value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    log_event(
        "crypto",
        "critical" if result["classification"] == "broken" else "warning",
        "ok",
        f"Legacy hash/KDF demo executed: {body.algorithm}",
        body.algorithm,
    )
    return result


@app.post("/api/crypto/legacy/asymmetric")
def api_legacy_asymmetric(body: AsymmetricDemoRequest):
    try:
        result = run_legacy_asymmetric_demo(body.algorithm, body.message)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    log_event(
        "crypto",
        "critical" if result["classification"] == "broken" else "warning",
        "ok",
        f"Legacy asymmetric demo executed: {body.algorithm}",
        body.algorithm,
    )
    return result


@app.post("/api/crypto/current/symmetric")
def api_current_symmetric(body: SymmetricDemoRequest):
    try:
        result = run_current_symmetric_demo(body.algorithm, body.plaintext)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if body.save_to_vault:
        conn = get_connection()
        conn.execute(
            "INSERT INTO vault_items (title, algorithm, classification, ciphertext_b64, nonce_or_iv, notes, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, datetime('now'))",
            (
                body.title,
                body.algorithm,
                result["classification"],
                result["ciphertext_b64"],
                result.get("nonce_b64", "")[:24],
                result["quantum_note"],
            ),
        )
        conn.commit()
        conn.close()

    log_event("crypto", "info", "ok", f"Current symmetric demo executed: {body.algorithm}", body.algorithm)
    return result


@app.post("/api/crypto/current/hash")
def api_current_hash(body: HashDemoRequest):
    try:
        result = run_current_hash_demo(body.algorithm, body.value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    log_event("crypto", "info", "ok", f"Current hash/KDF demo executed: {body.algorithm}", body.algorithm)
    return result


@app.post("/api/crypto/current/asymmetric")
def api_current_asymmetric(body: AsymmetricDemoRequest):
    try:
        result = run_current_asymmetric_demo(body.algorithm, body.message)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    log_event(
        "crypto",
        "info",
        "ok",
        f"Current (quantum-vulnerable) asymmetric demo executed: {body.algorithm}",
        body.algorithm,
    )
    return result


# ==============================================================================
# PQC & Hybrid APIs
# ==============================================================================
@app.post("/api/pqc/kem")
def api_pqc_kem(algorithm: str = "ML-KEM-768"):
    try:
        result = run_kem_demo(algorithm)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    log_event("pqc", "info", "ok", f"FIPS 203 KEM demo: {algorithm}", algorithm)
    return result


@app.post("/api/pqc/sign")
def api_pqc_sign(body: PQCSignRequest):
    try:
        result = run_signature_demo(body.algorithm, body.message)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    log_event("pqc", "info", "ok", f"PQC signature demo: {body.algorithm} ({result['signature_bytes']} B)", body.algorithm)
    return result


@app.post("/api/pqc/hybrid/kem")
def api_pqc_hybrid_kem():
    result = hybrid_x25519_mlkem768_exchange()
    log_event("pqc", "info", "ok", "Hybrid X25519+ML-KEM-768 exchange executed.", "X25519+ML-KEM-768")
    return result


@app.post("/api/pqc/hybrid/sign")
def api_pqc_hybrid_sign(body: PQCSignRequest):
    result = run_dual_signature_demo(body.message)
    log_event("pqc", "info", "ok", "Dual signature ECDSA-P256+ML-DSA-65 verified.", "ECDSA-P256+ML-DSA-65")
    return result


@app.get("/api/pqc/benchmark")
def api_pqc_benchmark(include_slow: bool = False):
    rows = benchmark_all_pqc(include_slow_slh=include_slow)
    return {"include_slow": include_slow, "results": rows}


# ==============================================================================
# Network & TLS Inspection APIs
# ==============================================================================
@app.get("/api/network/audit")
def api_network_audit():
    return audit_all_network_configs()


@app.get("/api/network/tls-context")
def api_tls_context(allow_tls12_fallback: bool = True):
    return inspect_ssl_context(allow_tls12_fallback=allow_tls12_fallback)


# ==============================================================================
# Intentional Blast-Radius Trap APIs
# ==============================================================================
@app.get("/api/traps/status")
def api_traps_status():
    return {
        "limits": {
            "public_key": LEGACY_PUBLIC_KEY_MAX_LEN,
            "signature": LEGACY_SIGNATURE_MAX_LEN,
            "session_token": LEGACY_SESSION_TOKEN_MAX_LEN,
        },
        "legacy_keys": fetch_all("SELECT * FROM legacy_keys ORDER BY id DESC LIMIT 10"),
        "legacy_signatures": fetch_all("SELECT * FROM legacy_signatures ORDER BY id DESC LIMIT 10"),
        "expanded_dual_signatures": fetch_all(
            "SELECT id, label, classical_alg, pqc_alg, verification_mode, total_bytes, verified, created_at "
            "FROM dual_signatures_expanded ORDER BY id DESC LIMIT 10"
        ),
    }


@app.post("/api/traps/store-key")
def api_trap_store_key(body: TrapKeyTestRequest):
    """Demonstrates public_key VARCHAR(128) failure when storing PQC keys."""
    if body.algorithm in KEM_SCHEMES:
        demo = run_kem_demo(body.algorithm)
        raw_bytes = demo["public_key_bytes"]
        pub_b64 = demo["public_key_preview_b64"] + ("A" * max(0, (raw_bytes * 4 // 3) - 44))
    elif body.algorithm == "Ed25519":
        demo = run_current_asymmetric_demo("Ed25519", "key-probe")
        raw_bytes = demo["public_key_bytes"]
        pub_b64 = base64.b64encode(b"K" * raw_bytes).decode("ascii")
    elif body.algorithm in SIG_SCHEMES:
        demo = run_signature_demo(body.algorithm, "key-probe")
        raw_bytes = demo["public_key_bytes"]
        pub_b64 = demo["public_key_b64"]
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported key algorithm: {body.algorithm}")

    try:
        validated = LegacyKeyCreate(
            key_name=body.key_name,
            algorithm=body.algorithm,
            public_key=pub_b64,
        )
    except ValidationError:
        log_event(
            "blast_radius_trap",
            "critical",
            "rejected_schema",
            f"public_key VARCHAR({LEGACY_PUBLIC_KEY_MAX_LEN}) rejected {body.algorithm} key ({raw_bytes} B / {len(pub_b64)} chars).",
            body.algorithm,
        )
        return JSONResponse(
            status_code=422,
            content={
                "stored": False,
                "trap": "legacy_keys.public_key VARCHAR(128)",
                "algorithm": body.algorithm,
                "raw_key_bytes": raw_bytes,
                "encoded_chars": len(pub_b64),
                "column_limit_chars": LEGACY_PUBLIC_KEY_MAX_LEN,
                "error": f"Blast-radius failure: {body.algorithm} public key ({raw_bytes} B) overflows VARCHAR({LEGACY_PUBLIC_KEY_MAX_LEN}).",
                "migration_fix": "Alter column to TEXT/BLOB and introduce algorithm agility metadata.",
            },
        )

    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO legacy_keys (key_name, algorithm, public_key, fingerprint, created_at) "
            "VALUES (?, ?, ?, ?, datetime('now'))",
            (
                validated.key_name,
                validated.algorithm,
                validated.public_key,
                hashlib.sha256(pub_b64.encode()).hexdigest()[:16],
            ),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    finally:
        conn.close()

    return {
        "stored": True,
        "algorithm": body.algorithm,
        "raw_key_bytes": raw_bytes,
        "encoded_chars": len(pub_b64),
        "column_limit_chars": LEGACY_PUBLIC_KEY_MAX_LEN,
    }


@app.post("/api/traps/store-signature")
def api_trap_store_signature(body: TrapSignatureTestRequest):
    """Attempt to store Ed25519 / ML-DSA-65 / SLH-DSA signature into legacy 128-char trap column."""
    if body.algorithm == "Ed25519":
        demo = run_current_asymmetric_demo("Ed25519", body.message)
        sig_b64 = demo["signature_b64"]
        raw_bytes = demo["signature_bytes"]
    elif body.algorithm in SIG_SCHEMES:
        demo = run_signature_demo(body.algorithm, body.message)
        sig_b64 = demo["signature_b64"]
        raw_bytes = demo["signature_bytes"]
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported signature algorithm: {body.algorithm}")

    payload_hash = hashlib.sha256(body.message.encode("utf-8")).hexdigest()

    try:
        validated = LegacySignatureCreate(
            label=body.label,
            algorithm=body.algorithm,
            payload_hash=payload_hash,
            signature=sig_b64,
        )
    except ValidationError:
        log_event(
            "blast_radius_trap",
            "critical",
            "rejected_schema",
            f"signature VARCHAR({LEGACY_SIGNATURE_MAX_LEN}) rejected {body.algorithm} ({raw_bytes} B / {len(sig_b64)} chars).",
            body.algorithm,
        )
        return JSONResponse(
            status_code=422,
            content={
                "stored": False,
                "trap": "legacy_signatures.signature VARCHAR(128)",
                "algorithm": body.algorithm,
                "raw_signature_bytes": raw_bytes,
                "encoded_chars": len(sig_b64),
                "column_limit_chars": LEGACY_SIGNATURE_MAX_LEN,
                "overflow_factor": round(len(sig_b64) / LEGACY_SIGNATURE_MAX_LEN, 1),
                "error": (
                    f"Blast-radius failure: dropping a {raw_bytes:,}-byte {body.algorithm} signature "
                    f"({len(sig_b64):,} b64 chars) into a {LEGACY_SIGNATURE_MAX_LEN}-char field fails validation."
                ),
                "migration_fix": (
                    "Migrate to dual_signatures_expanded (TEXT columns) with dual verification "
                    "(ECDSA-P256 + ML-DSA-65) via POST /api/traps/store-signature-migrated."
                ),
            },
        )

    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO legacy_signatures (label, algorithm, payload_hash, signature, created_at) "
            "VALUES (?, ?, ?, ?, datetime('now'))",
            (validated.label, validated.algorithm, validated.payload_hash, validated.signature),
        )
        conn.commit()
    finally:
        conn.close()

    log_event(
        "blast_radius_trap",
        "info",
        "stored_legacy",
        f"Legacy 128-char trap accepted compact {body.algorithm} signature ({raw_bytes} B).",
        body.algorithm,
    )
    return {
        "stored": True,
        "algorithm": body.algorithm,
        "raw_signature_bytes": raw_bytes,
        "encoded_chars": len(sig_b64),
        "column_limit_chars": LEGACY_SIGNATURE_MAX_LEN,
    }


@app.post("/api/traps/store-signature-migrated")
def api_trap_store_signature_migrated(body: TrapSignatureTestRequest):
    """Store expanded dual-verification signature (ECDSA-P256 + ML-DSA-65) safely."""
    dual = run_dual_signature_demo(body.message)
    env = dual["envelope"]
    payload_hash = hashlib.sha256(body.message.encode("utf-8")).hexdigest()
    total_bytes = env["classical_sig_bytes"] + env["pqc_sig_bytes"]

    conn = get_connection()
    conn.execute(
        """
        INSERT INTO dual_signatures_expanded (
            label, payload_hash, classical_alg, pqc_alg,
            classical_sig, pqc_sig, verification_mode, total_bytes, verified, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
        """,
        (
            body.label,
            payload_hash,
            env["classical_alg"],
            env["pqc_alg"],
            env["classical_sig_b64"],
            env["pqc_sig_b64"],
            env["verification_mode"],
            total_bytes,
            1 if dual["dual_verified"] else 0,
        ),
    )
    conn.commit()
    conn.close()

    log_event(
        "migration",
        "info",
        "stored_dual_expanded",
        f"Stored dual signature {env['classical_alg']}+{env['pqc_alg']} ({total_bytes} B total) in expanded table.",
        f"{env['classical_alg']}+{env['pqc_alg']}",
    )
    return {
        "stored": True,
        "table": "dual_signatures_expanded",
        "classical_alg": env["classical_alg"],
        "pqc_alg": env["pqc_alg"],
        "classical_sig_bytes": env["classical_sig_bytes"],
        "pqc_sig_bytes": env["pqc_sig_bytes"],
        "total_bytes": total_bytes,
        "dual_verified": dual["dual_verified"],
        "verification_mode": env["verification_mode"],
    }


@app.post("/api/traps/verify-legacy-jwt")
def api_verify_legacy_jwt(body: TrapSignatureTestRequest):
    """Simulate legacy compact JWT verification expecting short Ed25519/ECDSA signatures."""
    if body.algorithm == "Ed25519":
        demo = run_current_asymmetric_demo("Ed25519", body.message)
        sig_bytes = base64.b64decode(demo["signature_b64"])
    elif body.algorithm in SIG_SCHEMES:
        demo = run_signature_demo(body.algorithm, body.message)
        sig_bytes = base64.b64decode(demo["signature_b64"])
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported algorithm: {body.algorithm}")

    verdict = verify_legacy_compact_jwt_stub(body.algorithm, sig_bytes)
    log_event(
        "jwt_trap",
        "info" if verdict["accepted"] else "warning",
        "accepted" if verdict["accepted"] else "rejected",
        verdict["failure_reason"] or f"Compact JWT accepted for {body.algorithm}.",
        body.algorithm,
    )
    return verdict
