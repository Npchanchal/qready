"""Algorithm catalogue: classifies every primitive as quantum-safe, hybrid, quantum-vulnerable,
or classically weak.

Dates follow NIST IR 8547 (initial public draft, Nov 2024): quantum-vulnerable public-key
algorithms at 112-bit security are deprecated after 2030 and disallowed after 2035.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum


class Status(StrEnum):
    QUANTUM_SAFE = "quantum-safe"
    HYBRID = "hybrid"
    QUANTUM_VULNERABLE = "quantum-vulnerable"
    CLASSICAL_WEAK = "classical-weak"
    UNKNOWN = "unknown"


class Primitive(StrEnum):
    KEM = "kem"
    KEY_EXCHANGE = "key-agreement"
    SIGNATURE = "signature"
    PKE = "public-key-encryption"
    BLOCK_CIPHER = "block-cipher"
    MAC = "mac"
    HASH = "hash"
    PROTOCOL = "protocol"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Classification:
    name: str
    status: Status
    primitive: Primitive
    reason: str
    replacement: str
    nist_deprecated: int | None = None
    nist_disallowed: int | None = None


def _c(
    name: str,
    status: Status,
    primitive: Primitive,
    reason: str,
    replacement: str,
    deprecated: int | None = None,
    disallowed: int | None = None,
) -> Classification:
    return Classification(name, status, primitive, reason, replacement, deprecated, disallowed)


_RULES: list[tuple[re.Pattern[str], Classification]] = [
    # Post-quantum and hybrid
    (re.compile(r"x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|x25519kyber768|"
                r"mlkem768x25519|sntrup761x25519", re.I),
     _c("Hybrid ECDH+ML-KEM", Status.HYBRID, Primitive.KEY_EXCHANGE,
        "Hybrid key exchange: secure if either component holds", "Keep; plan pure ML-KEM later")),
    (re.compile(r"ml[-_]?kem|kyber", re.I),
     _c("ML-KEM", Status.QUANTUM_SAFE, Primitive.KEM, "NIST FIPS 203", "—")),
    (re.compile(r"ml[-_]?dsa|dilithium", re.I),
     _c("ML-DSA", Status.QUANTUM_SAFE, Primitive.SIGNATURE, "NIST FIPS 204", "—")),
    (re.compile(r"slh[-_]?dsa|sphincs", re.I),
     _c("SLH-DSA", Status.QUANTUM_SAFE, Primitive.SIGNATURE, "NIST FIPS 205 (hash-based)", "—")),
    (re.compile(r"fn[-_]?dsa|falcon", re.I),
     _c("FN-DSA", Status.QUANTUM_SAFE, Primitive.SIGNATURE, "NIST FIPS 206 (draft)", "—")),
    (re.compile(r"\b(lms|xmss)\b", re.I),
     _c("Stateful hash-based signature", Status.QUANTUM_SAFE, Primitive.SIGNATURE,
        "NIST SP 800-208; suited to firmware and code signing", "—")),
    # Classically broken or weak
    (re.compile(r"\bmd5\b|\bmd4\b", re.I),
     _c("MD5", Status.CLASSICAL_WEAK, Primitive.HASH, "Collisions are practical today",
        "SHA-256 or stronger")),
    (re.compile(r"\bsha-?1\b|sha1with|ecdsa-with-sha1|\bhs1\b", re.I),
     _c("SHA-1", Status.CLASSICAL_WEAK, Primitive.HASH, "Collisions demonstrated (SHAttered)",
        "SHA-256 or stronger")),
    (re.compile(r"\b(3des|des-ede3|tripledes|desede|des_ede|des-cbc|\bdes\b)", re.I),
     _c("DES/3DES", Status.CLASSICAL_WEAK, Primitive.BLOCK_CIPHER,
        "64-bit block (Sweet32); disallowed by NIST", "AES-256-GCM")),
    (re.compile(r"\brc4\b|arcfour", re.I),
     _c("RC4", Status.CLASSICAL_WEAK, Primitive.BLOCK_CIPHER, "Broken stream cipher",
        "AES-256-GCM or ChaCha20-Poly1305")),
    (re.compile(r"\becb\b", re.I),
     _c("ECB mode", Status.CLASSICAL_WEAK, Primitive.BLOCK_CIPHER, "Leaks plaintext patterns",
        "AES-GCM")),
    (re.compile(r"\b(ssl ?v?[23]|tls ?v?1(?:\.[01])?)(?![.\d])", re.I),
     _c("Legacy TLS/SSL", Status.CLASSICAL_WEAK, Primitive.PROTOCOL,
        "Deprecated protocol versions (RFC 8996)", "TLS 1.3 (TLS 1.2 minimum)")),
    (re.compile(r"^none$", re.I),
     _c("alg=none", Status.CLASSICAL_WEAK, Primitive.SIGNATURE, "Unsigned token",
        "Signed tokens only")),
    # Quantum-vulnerable public key
    (re.compile(r"rsa-?oaep|\brsaes|rsa1_5|rsa_pkcs1_oaep", re.I),
     _c("RSA encryption", Status.QUANTUM_VULNERABLE, Primitive.PKE,
        "Harvest-now-decrypt-later: wrapped keys and ciphertexts decryptable later",
        "ML-KEM-768 (hybrid with X25519 during transition)", 2030, 2035)),
    (re.compile(r"\b(rsa|rs256|rs384|rs512|ps256|ps384|ps512|rsassa|rsaes|rsa-oaep|rsa_pss|"
                r"rsa_pkcs1|sha\d+withrsa|ssh-rsa|rsa-sha2)", re.I),
     _c("RSA", Status.QUANTUM_VULNERABLE, Primitive.SIGNATURE,
        "Broken by Shor's algorithm on a large quantum computer",
        "ML-DSA-65 (signatures) / ML-KEM-768 (key transport)", 2030, 2035)),
    (re.compile(r"\b(ecdsa|es256|es384|es512|secp\d+r1|prime256v1|p-?256|p-?384|p-?521|"
                r"ecdsa-sha2|brainpool)", re.I),
     _c("ECDSA", Status.QUANTUM_VULNERABLE, Primitive.SIGNATURE, "Broken by Shor's algorithm",
        "ML-DSA-65 (or hybrid ECDSA+ML-DSA)", 2030, 2035)),
    (re.compile(r"\b(ed25519|ed448|eddsa|ssh-ed25519)\b", re.I),
     _c("EdDSA", Status.QUANTUM_VULNERABLE, Primitive.SIGNATURE, "Broken by Shor's algorithm",
        "ML-DSA-65 (or hybrid Ed25519+ML-DSA)", 2030, 2035)),
    (re.compile(r"\b(x25519|x448|ecdhe?|ecdh-es|curve25519-sha256(@libssh\.org)?)\b|"
                r"ecdh-sha2", re.I),
     _c("ECDH", Status.QUANTUM_VULNERABLE, Primitive.KEY_EXCHANGE,
        "Harvest-now-decrypt-later: recorded sessions decryptable later",
        "X25519MLKEM768 hybrid, then ML-KEM-768", 2030, 2035)),
    (re.compile(r"\b(dhe?|diffie[- ]?hellman|ffdhe\d+|modp)\b", re.I),
     _c("Finite-field DH", Status.QUANTUM_VULNERABLE, Primitive.KEY_EXCHANGE,
        "Broken by Shor's algorithm", "X25519MLKEM768 hybrid, then ML-KEM-768", 2030, 2035)),
    (re.compile(r"\bdsa\b|ssh-dss", re.I),
     _c("DSA", Status.CLASSICAL_WEAK, Primitive.SIGNATURE, "Withdrawn in FIPS 186-5",
        "ML-DSA-65")),
    # Symmetric and hashes that remain fine
    (re.compile(r"aes[-_]?256|aes256|chacha20", re.I),
     _c("AES-256 / ChaCha20", Status.QUANTUM_SAFE, Primitive.BLOCK_CIPHER,
        "Grover only halves key strength; 256-bit keys remain safe", "—")),
    (re.compile(r"aes[-_]?128|aes128", re.I),
     _c("AES-128", Status.QUANTUM_SAFE, Primitive.BLOCK_CIPHER,
        "Acceptable today; CNSA 2.0 requires AES-256 for national-security systems",
        "AES-256 for long-lived or high-value data")),
    (re.compile(r"sha-?2?-?(384|512)|sha3|shake256|hs384|hs512", re.I),
     _c("SHA-384/512 / SHA-3", Status.QUANTUM_SAFE, Primitive.HASH, "Adequate post-quantum margin",
        "—")),
    (re.compile(r"sha-?2?-?256|hs256|sha256", re.I),
     _c("SHA-256", Status.QUANTUM_SAFE, Primitive.HASH,
        "Fine for integrity; CNSA 2.0 prefers SHA-384", "SHA-384 for long-lived signatures")),
    (re.compile(r"umac-128|poly1305|gmac", re.I),
     _c("Symmetric MAC", Status.QUANTUM_SAFE, Primitive.MAC, "128-bit+ MAC", "—")),
]


def classify(name: str, *, key_bits: int | None = None) -> Classification:
    """Classify an algorithm name such as 'RS256', 'ecdsa_secp256r1_sha256' or 'X25519MLKEM768'."""
    text = (name or "").strip()
    for rx, cls in _RULES:
        if rx.search(text):
            if cls.name == "RSA" and key_bits is not None and key_bits < 2048:
                return _c(f"RSA-{key_bits}", Status.CLASSICAL_WEAK, cls.primitive,
                          "RSA below 2048 bits is breakable classically", cls.replacement)
            return cls
    return _c(text or "unknown", Status.UNKNOWN, Primitive.UNKNOWN,
              "Not in catalogue; review manually", "Review")


def worst(statuses: list[Status]) -> Status:
    order = [Status.CLASSICAL_WEAK, Status.QUANTUM_VULNERABLE, Status.UNKNOWN, Status.HYBRID,
             Status.QUANTUM_SAFE]
    for s in order:
        if s in statuses:
            return s
    return Status.UNKNOWN
