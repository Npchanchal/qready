from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any

from qready.algorithms import Classification, Status


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_WEIGHT = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 6,
    Severity.MEDIUM: 3,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

# Areas a finding can belong to. Every scanner and the manual inventory map into these.
AREAS = (
    "transport",        # TLS, VPN, IPsec, SSH
    "authentication",   # login, MFA, SAML, OIDC id_tokens, client certs, SSH keys
    "authorisation",    # access tokens, OAuth scopes, API gateways, mTLS between services
    "access-tokens",    # JWT/JWS/JWE, session tokens, API keys
    "pki",              # certificates, CAs, HSM-held keys, DSC
    "data-at-rest",     # database, backup and file encryption
    "code",             # crypto calls in source and configuration
    "dependencies",     # crypto libraries and their PQC capability
    "third-party",      # partners, payment rails, vendors
    "governance",       # inventory, ownership, agility, policy
)


@dataclass
class Finding:
    id: str
    area: str
    asset: str
    algorithm: str
    status: Status
    severity: Severity
    title: str
    detail: str
    recommendation: str
    source: str = "scan"
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = str(self.status)
        d["severity"] = str(self.severity)
        return d


def severity_for(cls: Classification, *, long_lived: bool = False,
                 exposed: bool = True) -> Severity:
    """Map an algorithm classification to a severity.

    Classically weak crypto is exploitable now, so it outranks quantum risk. Quantum-vulnerable
    key exchange on exposed links is HIGH because recorded traffic can be decrypted later
    (harvest now, decrypt later); signatures are MEDIUM until a quantum computer exists, unless
    they protect long-lived artefacts.
    """
    if cls.status == Status.CLASSICAL_WEAK:
        return Severity.CRITICAL if exposed else Severity.HIGH
    if cls.status == Status.QUANTUM_VULNERABLE:
        if cls.primitive.value in ("key-agreement", "kem", "public-key-encryption"):
            return Severity.HIGH if (exposed or long_lived) else Severity.MEDIUM
        return Severity.HIGH if long_lived else Severity.MEDIUM
    if cls.status == Status.UNKNOWN:
        return Severity.LOW
    return Severity.INFO
