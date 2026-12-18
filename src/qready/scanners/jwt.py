"""Access-token analyser for JWS/JWE (JWT) tokens. Never verifies or stores the token."""

from __future__ import annotations

import base64
import json
import time
from typing import Any

from qready.algorithms import Status, classify
from qready.findings import Finding, Severity

MAX_ACCESS_TOKEN_SECONDS = 3600
MAX_ID_TOKEN_SECONDS = 24 * 3600
# Browsers cap a single cookie at about 4 KB; ML-DSA-65 signatures alone are 3,309 bytes.
COOKIE_LIMIT = 4096
ML_DSA_65_SIG_B64 = 4412


def _b64url(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def decode(token: str) -> tuple[dict[str, Any], dict[str, Any] | None, int]:
    parts = token.strip().split(".")
    if len(parts) not in (3, 5):
        raise ValueError("Not a JWS (3 parts) or JWE (5 parts) compact token")
    header = json.loads(_b64url(parts[0]))
    payload = None
    if len(parts) == 3:
        try:
            payload = json.loads(_b64url(parts[1]))
        except (ValueError, json.JSONDecodeError):
            payload = None
    return header, payload, len(parts)


def _redact(payload: dict[str, Any] | None) -> dict[str, Any]:
    if not payload:
        return {}
    keep = ("iss", "aud", "exp", "iat", "nbf", "scope", "scp", "token_use", "typ", "azp")
    return {k: payload[k] for k in keep if k in payload}


def scan_jwt(token: str, *, asset: str = "token", kind: str = "access") -> list[Finding]:
    header, payload, nparts = decode(token)
    alg = str(header.get("alg", ""))
    findings: list[Finding] = []
    evidence = {"header": {k: v for k, v in header.items() if k != "jwk"},
                "claims": _redact(payload), "size_bytes": len(token)}
    area = "access-tokens"

    if nparts == 5:
        enc = str(header.get("enc", ""))
        cls = classify(alg)
        status = cls.status if alg.lower() not in ("dir", "a256kw", "a256gcmkw") else Status.QUANTUM_SAFE
        findings.append(Finding(
            id="JWE-KEY-MGMT", area=area, asset=asset, algorithm=f"{alg}/{enc}", status=status,
            severity=Severity.HIGH if status == Status.QUANTUM_VULNERABLE else Severity.INFO,
            title=f"Encrypted token key management {alg}",
            detail=("RSA-OAEP and ECDH-ES key transport can be recorded and decrypted later. "
                    "Encrypted tokens often carry PII (KYC, account numbers)."
                    if status == Status.QUANTUM_VULNERABLE else "Symmetric key management."),
            recommendation="Move to a hybrid ML-KEM key agreement when JOSE support lands; "
                           "until then keep JWE lifetime short and avoid PII in tokens",
            evidence=evidence,
        ))
        return findings

    if alg.lower() == "none" or not alg:
        findings.append(Finding(
            id="JWT-ALG-NONE", area=area, asset=asset, algorithm="none",
            status=Status.CLASSICAL_WEAK, severity=Severity.CRITICAL,
            title="Unsigned token (alg=none)",
            detail="Anyone can forge this token.", recommendation="Reject alg=none server-side",
            evidence=evidence,
        ))
    elif alg.upper().startswith("HS"):
        findings.append(Finding(
            id="JWT-HMAC", area=area, asset=asset, algorithm=alg, status=Status.QUANTUM_SAFE,
            severity=Severity.MEDIUM,
            title=f"{alg} shared-secret token",
            detail=("HMAC is not broken by quantum computers, but every verifier holds the signing "
                    "secret, so any compromised service can mint tokens for all others."),
            recommendation=("Use ≥256-bit random secrets kept in a vault, or asymmetric signing "
                            "with a migration path to ML-DSA"),
            evidence=evidence,
        ))
    else:
        cls = classify(alg)
        findings.append(Finding(
            id="JWT-SIG", area=area, asset=asset, algorithm=alg, status=cls.status,
            severity=Severity.MEDIUM if cls.status == Status.QUANTUM_VULNERABLE else Severity.INFO,
            title=f"Token signed with {alg}: {cls.status}",
            detail=(f"{cls.reason}. A quantum attacker could derive the private key from the "
                    "published JWKS and mint valid tokens for any user or scope."
                    if cls.status == Status.QUANTUM_VULNERABLE else cls.reason),
            recommendation=cls.replacement,
            evidence=evidence,
        ))
        if cls.status == Status.QUANTUM_VULNERABLE:
            projected = len(token) - len(token.split(".")[2]) + ML_DSA_65_SIG_B64
            findings.append(Finding(
                id="JWT-PQ-SIZE", area=area, asset=asset, algorithm="ML-DSA-65",
                status=Status.UNKNOWN,
                severity=Severity.MEDIUM if projected > COOKIE_LIMIT else Severity.LOW,
                title=f"Token would grow to ~{projected} bytes with ML-DSA-65",
                detail=("ML-DSA-65 signatures are 3,309 bytes. Tokens stored in cookies or sent in "
                        "headers through gateways with 4–8 KB limits may break."),
                recommendation=("Move to opaque reference tokens or server-side sessions for "
                                "browsers; raise gateway header limits; test before switching"),
                evidence={"current_bytes": len(token), "projected_bytes": projected},
            ))

    if payload is not None:
        exp, iat = payload.get("exp"), payload.get("iat")
        if exp is None:
            findings.append(Finding(
                id="JWT-NO-EXP", area=area, asset=asset, algorithm=alg,
                status=Status.CLASSICAL_WEAK, severity=Severity.HIGH,
                title="Token has no expiry (exp)",
                detail="Non-expiring bearer tokens stay valid if stolen.",
                recommendation="Set exp; keep access tokens ≤ 1 hour", evidence=evidence,
            ))
        elif isinstance(exp, (int, float)):
            limit = MAX_ID_TOKEN_SECONDS if kind == "id" else MAX_ACCESS_TOKEN_SECONDS
            start = iat if isinstance(iat, (int, float)) else time.time()
            lifetime = int(exp - start)
            if lifetime > limit:
                findings.append(Finding(
                    id="JWT-LONG-LIVED", area=area, asset=asset, algorithm=alg,
                    status=Status.UNKNOWN, severity=Severity.MEDIUM,
                    title=f"Token lifetime {lifetime // 60} minutes exceeds {limit // 60}",
                    detail="Long-lived bearer tokens widen the window for replay.",
                    recommendation="Shorten lifetime and use refresh tokens with rotation",
                    evidence=evidence,
                ))
    if "jku" in header or "x5u" in header:
        findings.append(Finding(
            id="JWT-REMOTE-KEY", area="authorisation", asset=asset, algorithm=alg,
            status=Status.CLASSICAL_WEAK, severity=Severity.HIGH,
            title="Token header points to a remote key (jku/x5u)",
            detail="Verifiers that follow jku/x5u can be tricked into trusting attacker keys.",
            recommendation="Pin JWKS URLs server-side; ignore jku/x5u from tokens",
            evidence=evidence,
        ))
    return findings
