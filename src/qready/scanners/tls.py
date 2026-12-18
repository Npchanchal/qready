"""TLS endpoint scanner.

Python's ssl module cannot report the negotiated key-exchange group, so hybrid post-quantum
support is probed with the OpenSSL 3.5+ command line (`s_client -groups X25519MLKEM768:...`).
When no suitable OpenSSL is found the probe is reported as unknown rather than guessed.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import ssl
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509

from qready.algorithms import Status, classify
from qready.findings import Finding, Severity
from qready.netguard import check_target
from qready.scanners.cert import cert_findings, cert_info

HYBRID_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
CLASSICAL_FALLBACK = "X25519:secp256r1:secp384r1"

_OPENSSL_CANDIDATES = (
    "/opt/homebrew/opt/openssl@3/bin/openssl",
    "/usr/local/opt/openssl@3/bin/openssl",
    "/usr/bin/openssl",
    "/usr/local/bin/openssl",
)


def find_openssl() -> str | None:
    """Return an OpenSSL binary that supports ML-KEM groups (3.5+), or None."""
    candidates = [os.environ.get("QREADY_OPENSSL"), shutil.which("openssl"), *_OPENSSL_CANDIDATES]
    for c in candidates:
        if not c or not Path(c).exists():
            continue
        try:
            out = subprocess.run([c, "version"], capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        m = re.search(r"OpenSSL (\d+)\.(\d+)", out)
        if m and (int(m.group(1)), int(m.group(2))) >= (3, 5):
            return c
    return None


@dataclass
class TlsResult:
    host: str
    port: int
    protocol: str | None = None
    cipher: str | None = None
    group: str | None = None
    hybrid_pq: bool | None = None
    legacy_protocols: list[str] = field(default_factory=list)
    certificate: dict | None = None
    error: str | None = None

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def _handshake(host: str, port: int, timeout: float) -> tuple[str | None, str | None, bytes | None]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cipher = tls.cipher()
            return tls.version(), cipher[0] if cipher else None, tls.getpeercert(binary_form=True)


def _probe_group(openssl: str, host: str, port: int, timeout: float) -> str | None:
    cmd = [openssl, "s_client", "-connect", f"{host}:{port}", "-servername", host,
           "-groups", f"{HYBRID_GROUPS}:{CLASSICAL_FALLBACK}", "-brief"]
    try:
        proc = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    text = proc.stdout + proc.stderr
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text)
    if m:
        return m.group(1)
    m = re.search(r"(?:Peer|Server) Temp Key:\s*([A-Za-z0-9_-]+)", text)
    return m.group(1) if m else None


def _accepts(openssl: str, host: str, port: int, flag: str, timeout: float) -> bool:
    cmd = [openssl, "s_client", "-connect", f"{host}:{port}", "-servername", host, flag,
           "-cipher", "DEFAULT@SECLEVEL=0", "-brief"]
    try:
        proc = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return False
    return "Protocol version:" in (proc.stdout + proc.stderr) and proc.returncode == 0


def scan_tls(host: str, port: int = 443, *, timeout: float = 8.0, check_legacy: bool = True,
             allow_private: bool | None = None) -> tuple[list[Finding], TlsResult]:
    check_target(host, allow_private=allow_private)
    asset = f"{host}:{port}"
    res = TlsResult(host=host, port=port)
    findings: list[Finding] = []
    try:
        res.protocol, res.cipher, der = _handshake(host, port, timeout)
    except (OSError, ssl.SSLError) as exc:
        res.error = str(exc)
        findings.append(Finding(
            id="TLS-UNREACHABLE", area="transport", asset=asset, algorithm="-",
            status=Status.UNKNOWN, severity=Severity.INFO, title="TLS handshake failed",
            detail=res.error, recommendation="Check host, port and firewall",
        ))
        return findings, res

    openssl = find_openssl()
    if openssl:
        res.group = _probe_group(openssl, host, port, timeout)
        if res.group:
            res.hybrid_pq = "mlkem" in res.group.lower() or "kyber" in res.group.lower()
        if check_legacy:
            for name, flag in (("TLSv1.0", "-tls1"), ("TLSv1.1", "-tls1_1")):
                if _accepts(openssl, host, port, flag, timeout):
                    res.legacy_protocols.append(name)

    proto_cls = classify(res.protocol or "")
    if proto_cls.status == Status.CLASSICAL_WEAK or res.legacy_protocols:
        findings.append(Finding(
            id="TLS-LEGACY", area="transport", asset=asset,
            algorithm=", ".join(res.legacy_protocols) or str(res.protocol),
            status=Status.CLASSICAL_WEAK, severity=Severity.CRITICAL,
            title="Legacy TLS versions accepted",
            detail="TLS 1.0/1.1 are deprecated (RFC 8996) and fail most Indian regulator audits.",
            recommendation="Disable TLS 1.0/1.1; prefer TLS 1.3 (hybrid ML-KEM needs TLS 1.3)",
        ))
    if res.protocol and res.protocol != "TLSv1.3":
        findings.append(Finding(
            id="TLS-NO13", area="transport", asset=asset, algorithm=res.protocol,
            status=Status.QUANTUM_VULNERABLE, severity=Severity.MEDIUM,
            title=f"Negotiated {res.protocol}, not TLS 1.3",
            detail="Hybrid post-quantum key exchange (X25519MLKEM768) is only defined for TLS 1.3.",
            recommendation="Enable TLS 1.3 on the server and load balancer",
        ))

    if res.hybrid_pq is True:
        findings.append(Finding(
            id="TLS-PQ-KEX", area="transport", asset=asset, algorithm=res.group or "",
            status=Status.HYBRID, severity=Severity.INFO,
            title=f"Hybrid post-quantum key exchange supported ({res.group})",
            detail="Sessions are protected against harvest-now-decrypt-later.",
            recommendation="Keep; monitor for pure ML-KEM support",
        ))
    elif res.hybrid_pq is False:
        findings.append(Finding(
            id="TLS-CLASSICAL-KEX", area="transport", asset=asset, algorithm=res.group or "",
            status=Status.QUANTUM_VULNERABLE, severity=Severity.HIGH,
            title=f"Classical key exchange only ({res.group})",
            detail=("Traffic recorded today can be decrypted once a cryptographically relevant "
                     "quantum computer exists (harvest now, decrypt later)."),
            recommendation=("Enable X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, AWS-LC, Go 1.24+, "
                            "or a CDN/WAF that supports it)"),
        ))
    else:
        findings.append(Finding(
            id="TLS-KEX-UNKNOWN", area="transport", asset=asset, algorithm="-",
            status=Status.UNKNOWN, severity=Severity.LOW,
            title="Could not determine key-exchange group",
            detail="Install OpenSSL 3.5+ or set QREADY_OPENSSL to probe hybrid ML-KEM support.",
            recommendation="Re-run with OpenSSL 3.5+",
        ))

    if der:
        info = cert_info(x509.load_der_x509_certificate(der))
        res.certificate = info.to_dict()
        findings.extend(cert_findings(info, asset=asset, area="pki", exposed=True))
    return findings, res
