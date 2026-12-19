"""Optional helper script to generate a local self-signed dev TLS certificate."""

from __future__ import annotations

import argparse
import datetime
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


DEFAULT_CERT_DIR = Path(__file__).resolve().parent.parent / "certs"


def generate_dev_certificate(
    out_dir: Path = DEFAULT_CERT_DIR,
    common_name: str = "localhost",
    days_valid: int = 365,
) -> tuple[Path, Path]:
    """Generate a self-signed ECDSA P-256 certificate for local HTTPS testing."""
    out_dir.mkdir(parents=True, exist_ok=True)
    cert_path = out_dir / "dev_cert.pem"
    key_path = out_dir / "dev_key.pem"

    private_key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "VaultLab-CryptoTestbed"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days_valid))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(private_key, hashes.SHA256())
    )

    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate local self-signed dev cert.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_CERT_DIR)
    parser.add_argument("--days", type=int, default=365)
    parser.add_argument("--check", action="store_true", help="Only verify cert generation API imports.")
    args = parser.parse_args()

    if args.check:
        print("OK: dev cert generator imports validated.")
        return

    cert_path, key_path = generate_dev_certificate(out_dir=args.out_dir, days_valid=args.days)
    print(f"Generated dev certificate: {cert_path}")
    print(f"Generated dev private key: {key_path}")
    print("Run with HTTPS:")
    print(
        f"  uvicorn app.main:app --host 127.0.0.1 --port 8443 "
        f"--ssl-certfile {cert_path} --ssl-keyfile {key_path}"
    )


if __name__ == "__main__":
    main()
