import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def b64u(obj) -> str:
    raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def make_jwt(header: dict, payload: dict, sig: bytes = b"x" * 256) -> str:
    return f"{b64u(header)}.{b64u(payload)}.{b64u(sig)}"


def make_cert(bits: int = 2048, days: int = 365) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.example.in")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=days))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def vuln_repo(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Crypto.java").write_text(
        'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\n'
        'MessageDigest md = MessageDigest.getInstance("MD5");\n'
        'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\n')
    (tmp_path / "src" / "auth.py").write_text(
        "import jwt, hashlib\n"
        "token = jwt.encode(claims, key, algorithm='RS256')\n"
        "h = hashlib.sha1(b'x')\n"
        "UIDAI_URL = 'https://auth.uidai.gov.in/'\n")
    (tmp_path / "src" / "pay.js").write_text(
        "const npci = require('./npci-upi-switch');\n"
        "crypto.generateKeyPairSync('ec', {namedCurve: 'P-256'});\n")
    (tmp_path / "nginx.conf").write_text(
        "ssl_protocols TLSv1 TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n")
    (tmp_path / "deploy.key").write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n")
    (tmp_path / "requirements.txt").write_text("pyjwt==2.8.0\ncryptography==42.0.0\n")
    (tmp_path / "go.mod").write_text("module x\n\ngo 1.22\n")
    (tmp_path / "pom.xml").write_text(
        "<project><properties><java.version>17</java.version></properties>"
        "<dependency><artifactId>bcprov-jdk18on</artifactId><version>1.78</version></dependency></project>")
    (tmp_path / "certs").mkdir()
    (tmp_path / "certs" / "old.pem").write_bytes(make_cert(1024))
    return tmp_path
