import struct
import time

import pytest
from conftest import make_cert, make_jwt

from qready.netguard import TargetNotAllowed, check_target
from qready.scanners.cert import scan_cert_files
from qready.scanners.code import scan_code
from qready.scanners.deps import scan_deps
from qready.scanners.idp import jwk_algorithm, scan_saml_metadata
from qready.scanners.jwt import scan_jwt
from qready.scanners.ssh import parse_kexinit


def ids(findings):
    return {f.id for f in findings}


def test_jwt_rs256_long_lived():
    now = int(time.time())
    tok = make_jwt({"alg": "RS256", "typ": "JWT"}, {"sub": "1", "iat": now, "exp": now + 86400})
    fs = scan_jwt(tok)
    assert {"JWT-SIG", "JWT-LONG-LIVED", "JWT-PQ-SIZE"} <= ids(fs)
    assert next(f for f in fs if f.id == "JWT-SIG").status == "quantum-vulnerable"


def test_jwt_none_and_no_exp():
    fs = scan_jwt(make_jwt({"alg": "none"}, {"sub": "1"}, b""))
    assert {"JWT-ALG-NONE", "JWT-NO-EXP"} <= ids(fs)
    assert any(f.severity == "critical" for f in fs)


def test_jwe_hndl():
    parts = [make_jwt({"alg": "RSA-OAEP-256", "enc": "A256GCM"}, {}).split(".")[0], "a", "b", "c", "d"]
    fs = scan_jwt(".".join(parts))
    assert fs[0].id == "JWE-KEY-MGMT" and fs[0].severity == "high"


def test_jwt_rejects_garbage():
    with pytest.raises(ValueError):
        scan_jwt("not-a-token")


def test_jwk_algorithm():
    assert jwk_algorithm({"kty": "EC", "crv": "P-256"}) == ("ECDSA-P-256", None)
    assert jwk_algorithm({"kty": "AKP", "alg": "ML-DSA-65"}) == ("ML-DSA-65", None)
    name, bits = jwk_algorithm({"kty": "RSA", "n": "AQAB" * 64})
    assert name == "RSA" and bits and bits > 1000


def test_saml_metadata():
    import base64

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    der = x509.load_pem_x509_certificate(make_cert(2048)).public_bytes(serialization.Encoding.DER)
    xml = f"""<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
      xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><md:IDPSSODescriptor>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>
      <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
      {base64.b64encode(der).decode()}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
      </md:IDPSSODescriptor></md:EntityDescriptor>"""
    fs = scan_saml_metadata(xml)
    assert any(f.id == "SAML-SIG-METHOD" and f.severity == "critical" for f in fs)
    assert any(f.id == "CERT-KEY" and f.area == "authentication" for f in fs)


def test_parse_kexinit():
    def nl(items):
        s = ",".join(items).encode()
        return struct.pack(">I", len(s)) + s
    payload = bytes([20]) + b"\0" * 16 + nl(["mlkem768x25519-sha256", "curve25519-sha256"]) + \
        nl(["ssh-ed25519"]) + nl(["aes256-gcm@openssh.com"]) * 2 + nl(["hmac-sha2-256"]) * 2
    k = parse_kexinit(payload)
    assert k["kex"][0] == "mlkem768x25519-sha256" and k["host_keys"] == ["ssh-ed25519"]


def test_code_scanner(vuln_repo):
    fs = scan_code(vuln_repo)
    found = ids(fs)
    assert "CODE-PRIVATE-KEY" in found
    assert "CODE-JCA" in found and "CODE-JWT-ALG" in found and "CODE-NGINX-PROTO" in found
    assert "CODE-THIRD-PARTY" in found
    labels = {f.asset for f in fs if f.id == "CODE-THIRD-PARTY"}
    assert any("UIDAI" in x for x in labels) and any("NPCI" in x for x in labels)
    groups = [f for f in fs if f.id == "CODE-TLS-GROUPS"]
    assert groups and groups[0].status == "hybrid"
    assert any(f.algorithm == "MD5" and f.status == "classical-weak" for f in fs)


def test_deps_scanner(vuln_repo):
    fs = scan_deps(vuln_repo)
    algs = {f.algorithm: f.status for f in fs if f.id == "DEP-CRYPTO-LIB"}
    assert algs["Go toolchain 1.22"] == "quantum-vulnerable"
    assert algs["Java release 17"] == "quantum-vulnerable"
    assert algs["BouncyCastle 1.78"] == "quantum-vulnerable"
    assert "DEP-TOKEN-LIB" in ids(fs)


def test_cert_files(vuln_repo):
    fs, infos = scan_cert_files(vuln_repo / "certs")
    assert infos[0].key_bits == 1024
    assert any(f.id == "CERT-KEY" and f.status == "classical-weak" for f in fs)


def test_netguard_blocks_private():
    for host in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "localhost"):
        with pytest.raises(TargetNotAllowed):
            check_target(host, allow_private=False)
    with pytest.raises(TargetNotAllowed):
        check_target("bad host;rm", allow_private=False)
