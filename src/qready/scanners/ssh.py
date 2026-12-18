"""SSH scanner: reads the server's plaintext KEXINIT to list key exchange, host key and cipher
algorithms. No authentication is attempted."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

from qready.algorithms import Status, classify
from qready.findings import Finding, Severity, severity_for
from qready.netguard import check_target

PQ_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com",
          "sntrup761x25519-sha512")


@dataclass
class SshResult:
    host: str
    port: int
    banner: str = ""
    kex: list[str] = field(default_factory=list)
    host_keys: list[str] = field(default_factory=list)
    ciphers: list[str] = field(default_factory=list)
    macs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed during SSH handshake")
        buf += chunk
    return buf


def _name_list(data: bytes, off: int) -> tuple[list[str], int]:
    (n,) = struct.unpack(">I", data[off:off + 4])
    raw = data[off + 4:off + 4 + n].decode("ascii", "replace")
    return [x for x in raw.split(",") if x], off + 4 + n


def parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    if payload[0] != 20:
        raise ValueError("Not an SSH_MSG_KEXINIT packet")
    off = 1 + 16
    names = ["kex", "host_keys", "ciphers_c2s", "ciphers_s2c", "macs_c2s", "macs_s2c"]
    out: dict[str, list[str]] = {}
    for name in names:
        out[name], off = _name_list(payload, off)
    return out


def fetch_kexinit(host: str, port: int, timeout: float) -> tuple[str, dict[str, list[str]]]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(b"SSH-2.0-qready_0.1\r\n")
        banner = b""
        while not banner.endswith(b"\n"):
            banner += _recv_exact(sock, 1)
            if len(banner) > 512:
                raise ValueError("SSH banner too long")
            if banner.endswith(b"\n") and not banner.startswith(b"SSH-"):
                banner = b""
        packet_len = struct.unpack(">I", _recv_exact(sock, 4))[0]
        if packet_len > 35000:
            raise ValueError("SSH packet too large")
        body = _recv_exact(sock, packet_len)
        pad = body[0]
        payload = body[1:packet_len - pad]
        return banner.decode("ascii", "replace").strip(), parse_kexinit(payload)


def scan_ssh(host: str, port: int = 22, *, timeout: float = 8.0,
             allow_private: bool | None = None) -> tuple[list[Finding], SshResult]:
    check_target(host, allow_private=allow_private)
    asset = f"ssh://{host}:{port}"
    res = SshResult(host=host, port=port)
    try:
        res.banner, k = fetch_kexinit(host, port, timeout)
    except (OSError, ValueError, ConnectionError) as exc:
        return [Finding(id="SSH-UNREACHABLE", area="transport", asset=asset, algorithm="-",
                        status=Status.UNKNOWN, severity=Severity.INFO,
                        title="SSH handshake failed", detail=str(exc),
                        recommendation="Check host and port")], res
    res.kex, res.host_keys = k["kex"], k["host_keys"]
    res.ciphers, res.macs = k["ciphers_s2c"], k["macs_s2c"]
    findings: list[Finding] = []

    pq = [x for x in res.kex if x in PQ_KEX]
    findings.append(Finding(
        id="SSH-PQ-KEX" if pq else "SSH-CLASSICAL-KEX", area="transport", asset=asset,
        algorithm=", ".join(pq) if pq else ", ".join(res.kex[:3]),
        status=Status.HYBRID if pq else Status.QUANTUM_VULNERABLE,
        severity=Severity.INFO if pq else Severity.HIGH,
        title="Post-quantum hybrid SSH key exchange offered" if pq else
        "SSH offers classical key exchange only",
        detail=f"Server banner {res.banner}",
        recommendation="Keep" if pq else "Upgrade to OpenSSH 9.9+ (mlkem768x25519-sha256)",
        evidence=res.to_dict(),
    ))
    weak = [x for x in res.kex + res.ciphers + res.macs
            if classify(x).status == Status.CLASSICAL_WEAK]
    if weak:
        findings.append(Finding(
            id="SSH-WEAK", area="transport", asset=asset, algorithm=", ".join(weak[:6]),
            status=Status.CLASSICAL_WEAK, severity=Severity.HIGH,
            title="SSH server still offers weak algorithms",
            detail="SHA-1, CBC/3DES or legacy DH groups are enabled.",
            recommendation="Remove them from sshd_config (KexAlgorithms, Ciphers, MACs)",
        ))
    for hk in res.host_keys:
        cls = classify(hk)
        if cls.status in (Status.QUANTUM_VULNERABLE, Status.CLASSICAL_WEAK):
            findings.append(Finding(
                id="SSH-HOSTKEY", area="authentication", asset=asset, algorithm=hk,
                status=cls.status, severity=severity_for(cls),
                title=f"SSH host key {hk}", detail=cls.reason,
                recommendation="Track OpenSSH PQ signature support; rotate host keys yearly",
            ))
    return findings, res
