from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from qready.algorithms import Status, classify
from qready.findings import Finding, Severity, severity_for

CERT_SUFFIXES = {".pem", ".crt", ".cer", ".der", ".cert"}


@dataclass
class CertInfo:
    subject: str
    issuer: str
    key_algorithm: str
    key_bits: int | None
    signature_algorithm: str
    not_after: str
    days_left: int
    self_signed: bool

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def describe_key(cert: x509.Certificate) -> tuple[str, int | None]:
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        oid = cert.public_key_algorithm_oid
        return (getattr(oid, "_name", None) or oid.dotted_string, None)
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"ECDSA-{key.curve.name}", key.curve.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size
    return type(key).__name__, None


def cert_info(cert: x509.Certificate) -> CertInfo:
    key_alg, bits = describe_key(cert)
    sig_oid = cert.signature_algorithm_oid
    sig_name = getattr(sig_oid, "_name", None) or sig_oid.dotted_string
    not_after = cert.not_valid_after_utc
    return CertInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        key_algorithm=key_alg,
        key_bits=bits,
        signature_algorithm=sig_name,
        not_after=not_after.isoformat(),
        days_left=(not_after - datetime.now(UTC)).days,
        self_signed=cert.subject == cert.issuer,
    )


def cert_findings(info: CertInfo, *, asset: str, area: str = "pki",
                  long_lived: bool = False, exposed: bool = True) -> list[Finding]:
    out: list[Finding] = []
    key_cls = classify(info.key_algorithm, key_bits=info.key_bits)
    bits = f"-{info.key_bits}" if info.key_bits and info.key_algorithm == "RSA" else ""
    out.append(Finding(
        id="CERT-KEY",
        area=area,
        asset=asset,
        algorithm=f"{info.key_algorithm}{bits}",
        status=key_cls.status,
        severity=severity_for(key_cls, long_lived=long_lived or info.days_left > 825,
                              exposed=exposed),
        title=f"Certificate key {info.key_algorithm}{bits}: {key_cls.status}",
        detail=f"{info.subject} (issuer {info.issuer}). {key_cls.reason}.",
        recommendation=key_cls.replacement if key_cls.status != Status.QUANTUM_SAFE else "None",
        evidence=info.to_dict(),
    ))
    sig_cls = classify(info.signature_algorithm)
    if sig_cls.status == Status.CLASSICAL_WEAK:
        out.append(Finding(
            id="CERT-SIG-WEAK", area=area, asset=asset, algorithm=info.signature_algorithm,
            status=sig_cls.status, severity=Severity.HIGH,
            title=f"Certificate signed with {info.signature_algorithm}",
            detail=sig_cls.reason, recommendation="Reissue with SHA-256 or stronger",
            evidence={"subject": info.subject},
        ))
    if info.days_left < 0:
        out.append(Finding(
            id="CERT-EXPIRED", area=area, asset=asset, algorithm=info.key_algorithm,
            status=Status.CLASSICAL_WEAK, severity=Severity.CRITICAL,
            title="Certificate expired", detail=f"Expired on {info.not_after}",
            recommendation="Renew immediately and automate renewal (ACME)",
        ))
    elif info.days_left < 30:
        out.append(Finding(
            id="CERT-EXPIRING", area=area, asset=asset, algorithm=info.key_algorithm,
            status=Status.UNKNOWN, severity=Severity.MEDIUM,
            title=f"Certificate expires in {info.days_left} days",
            detail=f"Expires {info.not_after}", recommendation="Renew and automate renewal",
        ))
    return out


def load_certs(data: bytes) -> list[x509.Certificate]:
    if b"-----BEGIN CERTIFICATE-----" in data:
        try:
            return x509.load_pem_x509_certificates(data)
        except ValueError:
            return []
    try:
        return [x509.load_der_x509_certificate(data)]
    except ValueError:
        return []


def scan_cert_files(root: Path) -> tuple[list[Finding], list[CertInfo]]:
    findings: list[Finding] = []
    infos: list[CertInfo] = []
    paths = [root] if root.is_file() else [
        p for p in root.rglob("*")
        if p.is_file() and p.suffix.lower() in CERT_SUFFIXES
        and not any(part in {".git", "node_modules", ".venv"} for part in p.parts)
    ]
    for path in paths:
        try:
            data = path.read_bytes()
        except OSError:
            continue
        for cert in load_certs(data):
            info = cert_info(cert)
            infos.append(info)
            findings.extend(cert_findings(info, asset=str(path), exposed=False))
    return findings, infos
