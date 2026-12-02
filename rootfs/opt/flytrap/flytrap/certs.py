"""Self-signed TLS certificates for the decoys, shaped like a device's own factory or first-boot certificate.

A certificate issued on the day the decoy first booted gives a new appliance away, so the start date is set
back by a stable 200 to 1100 days per decoy (the same decoy always gets the same age). Built with
python3-cryptography (already installed for paramiko); falls back to the openssl command line.
"""
from __future__ import annotations

import datetime
import hashlib
import os
import subprocess


def backdate_days(seed: str) -> int:
    return 200 + int(hashlib.sha256(seed.encode()).hexdigest()[:6], 16) % 900


def parse_subject(subject: str) -> list[tuple[str, str]]:
    """'/C=US/O=Acme/CN=x' -> [('C','US'), ('O','Acme'), ('CN','x')]"""
    out = []
    for part in subject.strip("/").split("/"):
        if "=" in part:
            k, v = part.split("=", 1)
            out.append((k.strip(), v))
    return out


def make_self_signed(subject: str, key_path: str, crt_path: str, days: int, seed: str) -> None:
    back = backdate_days(seed)
    try:
        _with_cryptography(subject, key_path, crt_path, days, back)
    except ImportError:
        subprocess.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
                        "-days", str(days), "-subj", subject, "-keyout", key_path, "-out", crt_path],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.chmod(key_path, 0o600)


def _with_cryptography(subject, key_path, crt_path, days, back):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    oids = {"C": NameOID.COUNTRY_NAME, "ST": NameOID.STATE_OR_PROVINCE_NAME, "L": NameOID.LOCALITY_NAME,
            "O": NameOID.ORGANIZATION_NAME, "OU": NameOID.ORGANIZATIONAL_UNIT_NAME, "CN": NameOID.COMMON_NAME,
            "emailAddress": NameOID.EMAIL_ADDRESS}
    name = x509.Name([x509.NameAttribute(oids[k], v) for k, v in parse_subject(subject) if k in oids])
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    start = (now - datetime.timedelta(days=back)).replace(hour=now.hour, minute=now.minute, second=now.second)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start)
            .not_valid_after(start + datetime.timedelta(days=days))
            .add_extension(ski, critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                   serialization.NoEncryption()))
    with open(crt_path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
