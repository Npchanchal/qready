"""CycloneDX 1.6 Cryptography Bill of Materials (CBOM) from qready findings."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from qready import __version__
from qready.algorithms import Primitive, Status, classify
from qready.findings import Finding

_PRIMITIVE = {
    Primitive.KEM: "kem", Primitive.KEY_EXCHANGE: "key-agree", Primitive.SIGNATURE: "signature",
    Primitive.PKE: "pke", Primitive.BLOCK_CIPHER: "block-cipher", Primitive.MAC: "mac",
    Primitive.HASH: "hash", Primitive.PROTOCOL: "other", Primitive.UNKNOWN: "unknown",
}

# NIST PQC security categories (1 = AES-128 ... 5 = AES-256); 0 for quantum-vulnerable.
_LEVELS = [
    (r"ml-?kem-?512", 1), (r"ml-?kem-?768|x25519mlkem768|secp256r1mlkem768|mlkem768x25519", 3),
    (r"ml-?kem-?1024|secp384r1mlkem1024", 5), (r"ml-?dsa-?44", 2), (r"ml-?dsa-?65", 3),
    (r"ml-?dsa-?87", 5), (r"slh-?dsa.*128", 1), (r"slh-?dsa.*192", 3), (r"slh-?dsa.*256", 5),
    (r"aes-?256|chacha20", 5), (r"aes-?128", 1), (r"sha-?2?-?512|sha-?2?-?384", 4),
    (r"sha-?2?-?256", 2),
]


def nist_level(name: str, status: Status) -> int | None:
    if status in (Status.QUANTUM_VULNERABLE, Status.CLASSICAL_WEAK):
        return 0
    for rx, lvl in _LEVELS:
        if re.search(rx, name, re.I):
            return lvl
    return None


def _ref(prefix: str, name: str) -> str:
    return f"{prefix}:{re.sub(r'[^a-z0-9.+-]+', '-', name.lower()).strip('-')}"


def build_cbom(findings: list[Finding], *, subject: str = "organisation") -> dict[str, Any]:
    algs: dict[str, dict[str, Any]] = {}
    certs: list[dict[str, Any]] = []
    for f in findings:
        if f.id == "CERT-KEY" and f.evidence.get("subject"):
            ev = f.evidence
            key_ref = _ref("crypto:alg", f.algorithm)
            sig_ref = _ref("crypto:alg", ev.get("signature_algorithm", "unknown"))
            for name in (f.algorithm, ev.get("signature_algorithm", "")):
                if name:
                    algs.setdefault(name, {"assets": set(), "areas": set()})["assets"].add(f.asset)
            certs.append({
                "type": "cryptographic-asset",
                "bom-ref": _ref("crypto:cert", f"{f.asset}-{ev['subject']}")[:200],
                "name": ev["subject"],
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": ev["subject"], "issuerName": ev.get("issuer", ""),
                        "notValidAfter": ev.get("not_after", ""),
                        "signatureAlgorithmRef": sig_ref, "subjectPublicKeyRef": key_ref,
                        "certificateFormat": "X.509",
                    },
                },
                "properties": [{"name": "qready:asset", "value": f.asset},
                               {"name": "qready:status", "value": str(f.status)}],
            })
            continue
        if f.algorithm in ("-", "", "external", "private key", "JWT") or f.source == "control":
            continue
        for name in [a.strip() for a in f.algorithm.split(",") if a.strip()]:
            entry = algs.setdefault(name, {"assets": set(), "areas": set()})
            entry["assets"].add(f.asset)
            entry["areas"].add(f.area)

    components: list[dict[str, Any]] = []
    for name, info in sorted(algs.items()):
        cls = classify(name)
        if cls.status == Status.UNKNOWN and not re.search(r"\d|rsa|ecdsa|ed", name, re.I):
            continue
        props: dict[str, Any] = {"primitive": _PRIMITIVE[cls.primitive],
                                 "parameterSetIdentifier": name}
        lvl = nist_level(name, cls.status)
        if lvl is not None:
            props["nistQuantumSecurityLevel"] = lvl
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": _ref("crypto:alg", name),
            "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
            "evidence": {"occurrences": [{"location": a} for a in sorted(info["assets"])[:50]]},
            "properties": [
                {"name": "qready:status", "value": str(cls.status)},
                {"name": "qready:areas", "value": ",".join(sorted(info["areas"]))},
                {"name": "qready:replacement", "value": cls.replacement},
                *([{"name": "qready:nist-disallowed-after", "value": str(cls.nist_disallowed)}]
                  if cls.nist_disallowed else []),
            ],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "qready",
                                      "version": __version__}]},
            "component": {"type": "application", "name": subject, "bom-ref": "subject"},
        },
        "components": components + certs,
    }
