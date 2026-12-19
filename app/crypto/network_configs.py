"""Network, TLS, Wi-Fi, SSH, and IPsec policy parser & scanner fixture module.

Loads all configuration files from configs/ and evaluates cryptographic posture
without relying on OS OpenSSL support for broken SSLv2/SSLv3/TLS1.0/1.1 sockets.
"""

from __future__ import annotations

import json
import re
import ssl
from pathlib import Path
from typing import Any

import yaml

CONFIGS_DIR = Path(__file__).resolve().parent.parent.parent / "configs"

# Explicit reference for AST/CBOM scanners — never used to open a live socket.
LEGACY_DISALLOWED_SSL_PROTOCOLS: tuple[str, ...] = (
    "ssl.PROTOCOL_SSLv23",
    "SSL 2.0",
    "SSL 3.0",
    "TLS 1.0",
    "TLS 1.1",
)
# Read-only reference to the deprecated ssl constant name (Python policy audit table)
_LEGACY_SSL_CONST_MAP: dict[str, int] = {
    "ssl.PROTOCOL_SSLv23": int(ssl.PROTOCOL_SSLv23),
}


def _finding(
    source: str,
    category: str,
    item: str,
    classification: str,
    detail: str,
) -> dict[str, Any]:
    return {
        "source": source,
        "category": category,
        "item": item,
        "classification": classification,
        "detail": detail,
    }


def parse_tls_legacy_json(path: Path | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    target = path or (CONFIGS_DIR / "tls_legacy.json")
    data = json.loads(target.read_text(encoding="utf-8"))
    findings: list[dict[str, Any]] = []

    const_ref = data.get("ssl_context_constant")
    if const_ref in _LEGACY_SSL_CONST_MAP:
        findings.append(
            _finding(
                target.name,
                "TLS",
                const_ref,
                "deprecated",
                "Legacy OpenSSL compatibility constant; replace with TLSVersion.TLSv1_3 / TLSv1_2.",
            )
        )

    for proto in data.get("enabled_protocols", []):
        cls = "broken" if proto.startswith("SSL") else "deprecated"
        findings.append(
            _finding(target.name, "TLS", proto, cls, f"Insecure protocol enabled: {proto}")
        )

    for cipher in data.get("cipher_suites", []):
        cls = "broken" if ("RC4" in cipher or "DES" in cipher or "EXP" in cipher) else "deprecated"
        findings.append(
            _finding(
                target.name,
                "TLS Cipher",
                cipher,
                cls,
                "Weak/static-RSA/CBC/RC4/3DES cipher suite disallowed by modern TLS policy.",
            )
        )

    return data, findings


def parse_nginx_legacy_conf(path: Path | None = None) -> tuple[str, list[dict[str, Any]]]:
    target = path or (CONFIGS_DIR / "nginx_legacy.conf")
    text = target.read_text(encoding="utf-8")
    findings: list[dict[str, Any]] = []

    proto_match = re.search(r"ssl_protocols\s+([^;]+);", text)
    if proto_match:
        for token in proto_match.group(1).split():
            if token in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
                cls = "broken" if token.startswith("SSL") else "deprecated"
                findings.append(
                    _finding(
                        target.name,
                        "Nginx TLS",
                        token,
                        cls,
                        f"Legacy Nginx ssl_protocols token detected: {token}",
                    )
                )

    cipher_match = re.search(r'ssl_ciphers\s+"?([^";]+)"?;', text)
    if cipher_match:
        for c in cipher_match.group(1).split(":"):
            if c.startswith("!"):
                continue
            cls = "broken" if ("RC4" in c or "DES" in c) else "deprecated"
            findings.append(
                _finding(
                    target.name,
                    "Nginx Cipher",
                    c,
                    cls,
                    f"Legacy cipher configured in Nginx: {c}",
                )
            )

    if "dhparam_1024" in text:
        findings.append(
            _finding(
                target.name,
                "Nginx DH",
                "DH-1024",
                "deprecated",
                "1024-bit DH parameter file configured (Logjam risk).",
            )
        )

    return text, findings


def parse_wifi_legacy_yaml(path: Path | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    target = path or (CONFIGS_DIR / "wifi_legacy.yaml")
    data = yaml.safe_load(target.read_text(encoding="utf-8"))
    findings: list[dict[str, Any]] = []

    for prof in data.get("profiles", []):
        proto = prof.get("security_protocol", "unknown")
        status = prof.get("status", "deprecated")
        findings.append(
            _finding(
                target.name,
                "Wi-Fi",
                f"{prof.get('name')} ({proto})",
                status,
                prof.get("notes", ""),
            )
        )

    return data, findings


def parse_ssh_ipsec_legacy_conf(path: Path | None = None) -> tuple[str, list[dict[str, Any]]]:
    target = path or (CONFIGS_DIR / "ssh_ipsec_legacy.conf")
    text = target.read_text(encoding="utf-8")
    findings: list[dict[str, Any]] = []

    checks = [
        ("diffie-hellman-group1-sha1", "SSH KEX", "broken", "1024-bit Oakley Group 2 + SHA-1."),
        ("ssh-rsa", "SSH HostKey", "deprecated", "SHA-1 RSA host key algorithm deprecated in OpenSSH."),
        ("3des-cbc", "SSH Cipher", "deprecated", "64-bit 3DES-CBC cipher (Sweet32)."),
        ("hmac-md5", "SSH MAC", "broken", "MD5-based HMAC."),
        ("keyexchange=ikev1", "IPsec", "deprecated", "IKEv1 deprecated (RFC 9395); migrate to IKEv2."),
        ("DH Group 2", "IPsec DH", "deprecated", "1024-bit MODP Group 2; weak finite-field DH."),
        ("3DES-SHA1", "IPsec Proposal", "broken", "3DES-SHA1 legacy IKEv1/ESP cipher proposal."),
    ]
    for needle, category, cls, detail in checks:
        if needle.lower() in text.lower():
            findings.append(_finding(target.name, category, needle, cls, detail))

    return text, findings


def parse_tls_current_json(path: Path | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    target = path or (CONFIGS_DIR / "tls_current.json")
    data = json.loads(target.read_text(encoding="utf-8"))
    findings: list[dict[str, Any]] = [
        _finding(
            target.name,
            "TLS",
            f"{data.get('primary_protocol')} (fallback {data.get('minimum_protocol')})",
            "current",
            "Hardened TLS 1.3 primary with AEAD-only TLS 1.2 fallback; quantum-vulnerable KEX.",
        )
    ]
    for suite in data.get("tls13_cipher_suites", []):
        findings.append(
            _finding(target.name, "TLS 1.3 Suite", suite, "current", "Approved TLS 1.3 AEAD suite.")
        )
    return data, findings


def parse_pqc_ready_json(path: Path | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    target = path or (CONFIGS_DIR / "pqc_ready.json")
    data = json.loads(target.read_text(encoding="utf-8"))
    protocols = data.get("protocols", {})
    findings: list[dict[str, Any]] = []

    for group in protocols.get("tls_1_3", {}).get("hybrid_key_exchange_groups", []):
        findings.append(
            _finding(target.name, "TLS 1.3 PQC", group, "pqc_hybrid", "Hybrid post-quantum KEM group.")
        )
    for kex in protocols.get("ssh", {}).get("kex_algorithms", []):
        findings.append(
            _finding(target.name, "SSH PQC", kex, "pqc_hybrid", "Hybrid post-quantum SSH KEX.")
        )
    ike = protocols.get("ipsec_ikev2", {})
    if ike.get("addke1"):
        findings.append(
            _finding(
                target.name,
                "IKEv2 PQC",
                f"RFC 9370 {ike['addke1']} / {ike.get('addke2', '')}".strip(" /"),
                "pqc_hybrid",
                "IKEv2 additional key exchange (ADDKE) with ML-KEM.",
            )
        )
    return data, findings


def audit_all_network_configs() -> dict[str, Any]:
    """Parse all 6 configuration files and return combined findings + summary counts."""
    tls_leg, f1 = parse_tls_legacy_json()
    nginx_txt, f2 = parse_nginx_legacy_conf()
    wifi_leg, f3 = parse_wifi_legacy_yaml()
    ssh_txt, f4 = parse_ssh_ipsec_legacy_conf()
    tls_cur, f5 = parse_tls_current_json()
    pqc_rdy, f6 = parse_pqc_ready_json()

    all_findings = f1 + f2 + f3 + f4 + f5 + f6
    counts: dict[str, int] = {}
    for item in all_findings:
        c = item["classification"]
        counts[c] = counts.get(c, 0) + 1

    return {
        "counts": counts,
        "findings": all_findings,
        "raw_configs": {
            "tls_legacy.json": tls_leg,
            "nginx_legacy.conf": nginx_txt,
            "wifi_legacy.yaml": wifi_leg,
            "ssh_ipsec_legacy.conf": ssh_txt,
            "tls_current.json": tls_cur,
            "pqc_ready.json": pqc_rdy,
        },
    }
