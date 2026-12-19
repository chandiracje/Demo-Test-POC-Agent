"""Tests for network, TLS, Wi-Fi, SSH/IPsec, and PQC-ready config parsers."""

from __future__ import annotations

from app.crypto.network_configs import audit_all_network_configs


def test_all_six_configs_parse_and_classify() -> None:
    audit = audit_all_network_configs()
    assert len(audit["raw_configs"]) == 6

    items = {f["item"] for f in audit["findings"]}
    sources = {f["source"] for f in audit["findings"]}
    assert sources == {
        "tls_legacy.json",
        "nginx_legacy.conf",
        "wifi_legacy.yaml",
        "ssh_ipsec_legacy.conf",
        "tls_current.json",
        "pqc_ready.json",
    }

    # Legacy TLS
    for token in ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS_RSA_WITH_AES_128_CBC_SHA", "RC4-MD5", "DES-CBC3-SHA", "ssl.PROTOCOL_SSLv23"):
        assert token in items, f"Missing expected finding: {token}"

    # Nginx legacy
    assert "TLSv1" in items and "TLSv1.1" in items

    # Wi-Fi profiles
    assert any("WEP" in i for i in items)
    assert any("WPA2-TKIP" in i for i in items)
    assert any("WPA3-SAE" in i for i in items)

    # SSH & IPsec legacy
    for token in ("diffie-hellman-group1-sha1", "ssh-rsa", "DH Group 2", "3DES-SHA1"):
        assert token in items

    # PQC ready
    assert "X25519MLKEM768" in items
    assert "mlkem768x25519-sha256" in items
    assert any("RFC 9370" in i and "ML-KEM" in i for i in items)
