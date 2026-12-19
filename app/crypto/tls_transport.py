"""Current best-practice TLS transport builder (TLS 1.3 primary + TLS 1.2 AEAD fallback).

Disables SSLv2, SSLv3, TLS 1.0, TLS 1.1, TLS compression, static RSA, CBC, RC4, and 3DES.
"""

from __future__ import annotations

import ssl
from pathlib import Path
from typing import Any

TLS12_AEAD_CIPHERS = (
    "ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-RSA-AES128-GCM-SHA256"
)


def build_current_ssl_context(
    certfile: str | Path | None = None,
    keyfile: str | Path | None = None,
    allow_tls12_fallback: bool = True,
    server_side: bool = True,
) -> ssl.SSLContext:
    """Build a hardened ssl.SSLContext enforcing TLS 1.3 with optional TLS 1.2 AEAD fallback."""
    purpose = ssl.Purpose.CLIENT_AUTH if server_side else ssl.Purpose.SERVER_AUTH
    context = ssl.create_default_context(purpose)

    context.minimum_version = (
        ssl.TLSVersion.TLSv1_2 if allow_tls12_fallback else ssl.TLSVersion.TLSv1_3
    )
    context.maximum_version = ssl.TLSVersion.TLSv1_3

    # Explicitly disable TLS compression; minimum_version blocks SSLv2/SSLv3/TLS 1.0/TLS 1.1
    context.options |= ssl.OP_NO_COMPRESSION

    if allow_tls12_fallback:
        context.set_ciphers(TLS12_AEAD_CIPHERS)

    if certfile and keyfile:
        context.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))

    return context


def inspect_ssl_context(allow_tls12_fallback: bool = True) -> dict[str, Any]:
    """Inspect active SSLContext settings safely without opening a network socket."""
    ctx = build_current_ssl_context(allow_tls12_fallback=allow_tls12_fallback)
    enabled_ciphers = ctx.get_ciphers()
    tls13_suites = [c["name"] for c in enabled_ciphers if c.get("protocol") == "TLSv1.3"]
    tls12_suites = [c["name"] for c in enabled_ciphers if c.get("protocol") == "TLSv1.2"]
    return {
        "openssl_version": ssl.OPENSSL_VERSION,
        "minimum_version": ctx.minimum_version.name,
        "maximum_version": ctx.maximum_version.name,
        "tls12_fallback_enabled": allow_tls12_fallback,
        "tls13_cipher_suites": tls13_suites,
        "tls12_fallback_cipher_suites": tls12_suites,
        "compression_disabled": bool(ctx.options & ssl.OP_NO_COMPRESSION),
        "legacy_protocols_disabled": ctx.minimum_version >= ssl.TLSVersion.TLSv1_2,
        "configured_ciphers_spec": TLS12_AEAD_CIPHERS,
        "quantum_status": "quantum_vulnerable_key_exchange_until_hybrid_tls",
    }
