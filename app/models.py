"""Pydantic v2 schemas and intentional API-layer blast-radius length traps."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from pydantic import BaseModel, Field

from app.crypto.current_asymmetric import ed25519_sign, ed25519_verify, generate_ed25519

LEGACY_PUBLIC_KEY_MAX_LEN = 128
LEGACY_SIGNATURE_MAX_LEN = 128
LEGACY_SESSION_TOKEN_MAX_LEN = 256


# --- Intentional tight-column / short-field API trap models ---
class LegacyKeyCreate(BaseModel):
    key_name: str = Field(..., max_length=64)
    algorithm: str = Field(..., max_length=64)
    public_key: str = Field(
        ...,
        max_length=LEGACY_PUBLIC_KEY_MAX_LEN,
        description="TRAP: Tight 128-char field sized for Ed25519/ECDSA only.",
    )


class LegacySignatureCreate(BaseModel):
    label: str = Field(..., max_length=64)
    algorithm: str = Field(..., max_length=64)
    payload_hash: str = Field(..., max_length=64)
    signature: str = Field(
        ...,
        max_length=LEGACY_SIGNATURE_MAX_LEN,
        description="TRAP: Tight 128-char field — rejects ML-DSA-65 (3,309 B) and SLH-DSA (7,856+ B).",
    )


class LegacySessionCreate(BaseModel):
    username: str = Field(..., max_length=64)
    token_type: str = Field(default="legacy_jwt", max_length=32)
    session_token: str = Field(
        ...,
        max_length=LEGACY_SESSION_TOKEN_MAX_LEN,
        description="TRAP: Tight 256-char field — rejects PQC-signed JWTs.",
    )


# --- Expanded migration-ready dual-verification models ---
class DualSignatureCreate(BaseModel):
    label: str = Field(..., max_length=64)
    message: str = Field(default="VaultLab migrated transaction authorization")
    pqc_alg: str = Field(default="ML-DSA-65")


class DualSignatureEnvelope(BaseModel):
    classical_alg: str
    pqc_alg: str
    classical_sig_b64: str
    pqc_sig_b64: str
    verification_mode: str = "dual_required"
    classical_sig_bytes: int
    pqc_sig_bytes: int


# --- Crypto API request models ---
class SymmetricDemoRequest(BaseModel):
    algorithm: str
    plaintext: str = "VaultLab sensitive payroll record #4092"
    save_to_vault: bool = False
    title: str = "Interactive Vault Demo"


class HashDemoRequest(BaseModel):
    algorithm: str
    value: str = "VaultLabDemoPassword!2026"


class AsymmetricDemoRequest(BaseModel):
    algorithm: str
    message: str = "VaultLab signed ledger entry #1001"


class PQCSignRequest(BaseModel):
    algorithm: str = "ML-DSA-65"
    message: str = "VaultLab post-quantum attestation"


class TrapSignatureTestRequest(BaseModel):
    algorithm: str = Field(
        default="ML-DSA-65",
        description="Try Ed25519 (passes), ML-DSA-65 (fails), or SLH-DSA-SHA2-128s (fails).",
    )
    label: str = "trap-demo-sig"
    message: str = "VaultLab high-value wire transfer #7741"


class TrapKeyTestRequest(BaseModel):
    algorithm: str = "ML-KEM-768"
    key_name: str = "trap-demo-key"


class LoginRequest(BaseModel):
    username: str
    password: str


# --- Legacy compact JWT/token verification stub ---
def build_legacy_ed25519_jwt(subject: str) -> dict[str, Any]:
    """Build a compact Ed25519-signed JWT-like token fitting inside VARCHAR(256)."""
    priv = generate_ed25519()
    pub = priv.public_key()
    header = base64.urlsafe_b64encode(json.dumps({"alg": "EdDSA", "typ": "JWT"}).encode()).rstrip(b"=")
    payload = base64.urlsafe_b64encode(json.dumps({"sub": subject, "iss": "vaultlab"}).encode()).rstrip(b"=")
    signing_input = header + b"." + payload
    sig = ed25519_sign(priv, signing_input)
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=")
    token = (signing_input + b"." + sig_b64).decode("ascii")
    return {
        "token": token,
        "token_length": len(token),
        "signature_bytes": len(sig),
        "signature_b64_length": len(sig_b64),
        "verified": ed25519_verify(pub, signing_input, sig),
    }


def verify_legacy_compact_jwt_stub(algorithm: str, raw_signature_bytes: bytes) -> dict[str, Any]:
    """Simulate a legacy JWT verifier hard-capped for Ed25519/ECDSA compact signatures."""
    sig_b64url = base64.urlsafe_b64encode(raw_signature_bytes).rstrip(b"=").decode("ascii")
    header_payload_sample = "eyJhbGciOiAi" + "X" * 44
    simulated_token_len = len(header_payload_sample) + 1 + len(sig_b64url)

    fits_sig_limit = len(sig_b64url) <= LEGACY_SIGNATURE_MAX_LEN
    fits_session_limit = simulated_token_len <= LEGACY_SESSION_TOKEN_MAX_LEN

    return {
        "algorithm": algorithm,
        "signature_raw_bytes": len(raw_signature_bytes),
        "signature_b64url_chars": len(sig_b64url),
        "legacy_sig_limit_chars": LEGACY_SIGNATURE_MAX_LEN,
        "simulated_jwt_chars": simulated_token_len,
        "legacy_session_limit_chars": LEGACY_SESSION_TOKEN_MAX_LEN,
        "accepted": fits_sig_limit and fits_session_limit,
        "payload_sha256": hashlib.sha256(raw_signature_bytes).hexdigest()[:16],
        "failure_reason": (
            None
            if (fits_sig_limit and fits_session_limit)
            else (
                f"Legacy compact JWT verifier rejected {algorithm}: "
                f"signature is {len(raw_signature_bytes)} B ({len(sig_b64url)} b64url chars) "
                f"> {LEGACY_SIGNATURE_MAX_LEN}-char limit; simulated JWT is {simulated_token_len} chars "
                f"> {LEGACY_SESSION_TOKEN_MAX_LEN}-char session_token limit."
            )
        ),
        "recommended_migration": (
            None
            if (fits_sig_limit and fits_session_limit)
            else "Replace compact VARCHAR(256) JWT storage with opaque server-side session IDs or expanded TEXT columns + dual verification."
        ),
    }
