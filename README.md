# VaultLab-CryptoTestbed (`demo-vulnerable-api`)

> **TESTBED ONLY — Contains intentionally insecure legacy cryptography for scanner testing.**

A complete, runnable, multi-page fintech/enterprise security portal (`VaultLab Portal`) built with **Python 3.13 + FastAPI + SQLite + Jinja2/Tailwind/JS** for testing Post-Quantum Cryptography (PQC) scanners, CycloneDX CBOM generators, and automated migration agents.

## Quick Start (Single Command)

```powershell
# From demo-vulnerable-api/
uv venv --python 3.13 .venv
uv pip install --python .\.venv\Scripts\python.exe -r requirements.txt

# Launch portal (auto-initializes SQLite + demo fixtures)
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open: `http://127.0.0.1:8000` (Swagger OpenAPI docs at `http://127.0.0.1:8000/docs`).

Optional local HTTPS self-signed dev certificate:
```powershell
.\.venv\Scripts\python.exe scripts\generate_dev_cert.py
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8443 --ssl-certfile certs\dev_cert.pem --ssl-keyfile certs\dev_key.pem
```

## Portal Pages

| Route | Purpose |
| --- | --- |
| `/` | Dashboard — crypto posture counts, blast-radius traps, config audit summary |
| `/login` | Auth Lab — MD5 / PBKDF2-SHA1-1000 vs PBKDF2-SHA256 / Argon2id + weak `random.randint` token demo |
| `/vault` | Data Vault — runnable Legacy vs Current symmetric ciphers, hashes, and KDFs |
| `/keys` | Key Management & Blast-Radius Traps — `VARCHAR(128)` failure vs dual-verification expanded migration |
| `/network` | Network / TLS / Wi-Fi / SSH / IPsec policy findings + active `ssl.SSLContext` inspection |
| `/lab` | PQC Lab — live ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), hybrid demos & benchmark |
| `/audit` | SQLite-backed filterable audit log |

## Cryptographic Inventory

### A. Outdated / Deprecated / Broken
- **`app/crypto/legacy_symmetric.py`**: Single `DES` (56-bit), `3DES` (2-key & 3-key), `RC4`/`ARC4`, `RC2`, `Blowfish`, `CAST5`, `IDEA`, `SEED`, `AES-ECB`, `CFB`, `CFB8`, `OFB`, unauthenticated `AES-CBC`, hardcoded keys/IVs/salt, and `random.randint` token PRNG.
- **`app/crypto/legacy_hashing.py`**: `MD4`, `MD5` (digest + unsalted password hash), `SHA-1`, `PBKDF2-HMAC-SHA1` (1,000 iterations, short hardcoded salt), `RIPEMD-160`.
- **`app/crypto/legacy_asymmetric.py`**: `RSA-1024` (PKCS#1 v1.5 enc/sign), `DSA-1024`, `DH-1024` (RFC 2409 Group 2 + callable generator).
- **`configs/` + `app/crypto/network_configs.py`**:
  - `tls_legacy.json`, `nginx_legacy.conf`: `SSL 2.0`, `SSL 3.0`, `TLS 1.0`, `TLS 1.1`, `TLS_RSA_WITH_AES_128_CBC_SHA`, `RC4-MD5`, `DES-CBC3-SHA`, `ssl.PROTOCOL_SSLv23`.
  - `wifi_legacy.yaml`: `WEP` (64/128-bit hex stubs), `WPA` (TKIP), `WPA2-TKIP`, plus modern `WPA3-SAE`.
  - `ssh_ipsec_legacy.conf`: `diffie-hellman-group1-sha1`, `ssh-rsa`, `IKEv1` (`DH Group 2` / `3DES-SHA1`).

### B. Current Standard (Classical / Quantum-Vulnerable Asymmetric)
- **`app/crypto/current_symmetric.py`**: `AES-128-GCM`, `AES-256-GCM`, `AES-128-CBC`+HMAC-SHA256, `AES-256-CBC`+HMAC-SHA256, `SHA-256`, `SHA-384`, `Argon2id`, `PBKDF2-HMAC-SHA256` (600k iterations).
- **`app/crypto/current_asymmetric.py`**: `RSA-2048`/`3072` (OAEP + PSS/PKCS1v15), `ECDSA` (P-256/P-384), `ECDH` (`X25519` & P-256), `Ed25519`, `DH-2048`.
- **`app/crypto/tls_transport.py` + `configs/tls_current.json`**: `ssl.SSLContext` enforcing **TLS 1.3** with AEAD-only **TLS 1.2** fallback.

### C. Post-Quantum Cryptography (FIPS 203 / 204 / 205) & Hybrids
- **`app/crypto/pqc_fips.py` (via `pqcrypto`)**:
  - **FIPS 203**: `ML-KEM-512` (800/768/32 B), `ML-KEM-768` (1,184/1,088/32 B), `ML-KEM-1024` (1,568/1,568/32 B).
  - **FIPS 204**: `ML-DSA-44` (1,312/2,420 B), `ML-DSA-65` (1,952/3,309 B), `ML-DSA-87` (2,592/4,627 B).
  - **FIPS 205**: `SLH-DSA-SHA2-128s` (7,856 B), `128f` (17,088 B), `192s` (16,224 B), `256s` (29,792 B), plus `SHAKE-128s`/`128f`.
- **`app/crypto/pqc_hybrid.py` + `configs/pqc_ready.json`**: `X25519 + ML-KEM-768` (HKDF-SHA256), dual-verification `ECDSA-P256 + ML-DSA-65`, and protocol stubs for TLS 1.3 `X25519MLKEM768`, SSH `mlkem768x25519-sha256`, and IKEv2 RFC 9370 `ML-KEM`.

## Intentional Blast-Radius Traps

SQLite tables declare **both** tight `VARCHAR(N)` column definitions and explicit `CHECK(length(col) <= N)` constraints alongside Pydantic `max_length` checks:
- `legacy_keys.public_key VARCHAR(128)` — rejects `ML-KEM-768` (1,184 B) & `ML-DSA-65` (1,952 B).
- `legacy_signatures.signature VARCHAR(128)` — rejects `ML-DSA-65` (3,309 B) & `SLH-DSA-SHA2-128s` (7,856 B).
- `legacy_sessions.session_token VARCHAR(256)` — legacy compact JWT stub rejects PQC-signed JWTs.
- **Safe migration target:** `dual_signatures_expanded` (`TEXT` columns) via `POST /api/traps/store-signature-migrated`.

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
