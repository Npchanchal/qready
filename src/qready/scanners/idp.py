"""Identity provider scanners: OpenID Connect discovery + JWKS, and SAML metadata."""

from __future__ import annotations

import base64
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlparse

import httpx

from qready.algorithms import Status, classify
from qready.findings import Finding, Severity, severity_for
from qready.netguard import check_target
from qready.scanners.cert import cert_findings, cert_info, load_certs

TIMEOUT = 10.0


def _get(url: str, allow_private: bool | None) -> httpx.Response:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError("Only https:// URLs are scanned")
    check_target(parsed.hostname or "", allow_private=allow_private)
    resp = httpx.get(url, timeout=TIMEOUT, follow_redirects=False,
                     headers={"User-Agent": "qready/0.1 (+quantum readiness scan)"})
    resp.raise_for_status()
    return resp


def jwk_algorithm(key: dict[str, Any]) -> tuple[str, int | None]:
    kty = key.get("kty")
    if kty == "RSA" and "n" in key:
        n = base64.urlsafe_b64decode(key["n"] + "=" * (-len(key["n"]) % 4))
        return "RSA", int.from_bytes(n, "big").bit_length()
    if kty == "EC":
        return f"ECDSA-{key.get('crv', '?')}", None
    if kty == "OKP":
        return str(key.get("crv", "EdDSA")), None
    if kty == "AKP":  # JOSE key type for ML-DSA (draft-ietf-cose-dilithium)
        return str(key.get("alg", "ML-DSA")), None
    if kty == "oct":
        return "HMAC", (len(key.get("k", "")) * 6) if key.get("k") else None
    return str(key.get("alg") or kty or "unknown"), None


def scan_oidc(issuer: str, *, allow_private: bool | None = None) -> list[Finding]:
    issuer = issuer.rstrip("/")
    url = issuer if issuer.endswith("openid-configuration") else \
        f"{issuer}/.well-known/openid-configuration"
    findings: list[Finding] = []
    conf = _get(url, allow_private).json()
    asset = conf.get("issuer", issuer)

    for field, area in (("id_token_signing_alg_values_supported", "authentication"),
                        ("token_endpoint_auth_signing_alg_values_supported", "authorisation"),
                        ("request_object_signing_alg_values_supported", "authorisation"),
                        ("userinfo_signing_alg_values_supported", "authentication")):
        algs = conf.get(field) or []
        if not algs:
            continue
        statuses = {a: classify(a).status for a in algs}
        pq = [a for a, s in statuses.items() if s in (Status.QUANTUM_SAFE, Status.HYBRID)
              and not a.upper().startswith("HS")]
        weak = [a for a, s in statuses.items() if s == Status.CLASSICAL_WEAK]
        if weak:
            findings.append(Finding(
                id="OIDC-WEAK-ALG", area=area, asset=asset, algorithm=", ".join(weak),
                status=Status.CLASSICAL_WEAK, severity=Severity.CRITICAL,
                title=f"{field} allows weak algorithms",
                detail=f"Advertised: {', '.join(algs)}",
                recommendation="Remove none/SHA-1 based algorithms from the IdP",
            ))
        findings.append(Finding(
            id="OIDC-ALGS", area=area, asset=asset, algorithm=", ".join(algs),
            status=Status.QUANTUM_SAFE if pq else Status.QUANTUM_VULNERABLE,
            severity=Severity.INFO if pq else Severity.MEDIUM,
            title=f"{field}: {'post-quantum option present' if pq else 'no post-quantum option'}",
            detail=f"Advertised: {', '.join(algs)}",
            recommendation=("Ask the IdP vendor for ML-DSA (JOSE 'ML-DSA-65') support dates; "
                            "plan dual-signing during migration"),
        ))

    jwks_uri = conf.get("jwks_uri")
    if jwks_uri:
        try:
            keys = _get(jwks_uri, allow_private).json().get("keys", [])
        except (httpx.HTTPError, ValueError) as exc:
            keys = []
            findings.append(Finding(
                id="OIDC-JWKS-ERR", area="authorisation", asset=jwks_uri, algorithm="-",
                status=Status.UNKNOWN, severity=Severity.LOW, title="Could not fetch JWKS",
                detail=str(exc), recommendation="Check jwks_uri",
            ))
        for key in keys:
            name, bits = jwk_algorithm(key)
            cls = classify(name, key_bits=bits)
            label = f"{name}-{bits}" if name == "RSA" and bits else name
            findings.append(Finding(
                id="JWKS-KEY", area="authorisation", asset=f"{asset} kid={key.get('kid', '?')}",
                algorithm=label, status=cls.status,
                severity=severity_for(cls, long_lived=True),
                title=f"Token signing key {label}: {cls.status}",
                detail=("Published signing keys are the master key for every access and ID token. "
                        "Once a quantum computer can derive the private key from this public key, "
                        "an attacker can mint tokens for any user." if
                        cls.status == Status.QUANTUM_VULNERABLE else cls.reason),
                recommendation=cls.replacement,
                evidence={"kid": key.get("kid"), "kty": key.get("kty"), "alg": key.get("alg"),
                          "use": key.get("use")},
            ))
            for x5c in key.get("x5c", [])[:1]:
                for cert in load_certs(base64.b64decode(x5c)):
                    findings.extend(cert_findings(cert_info(cert), asset=f"{asset} x5c",
                                                  area="pki", long_lived=True))
    return findings


_NS = {"md": "urn:oasis:names:tc:SAML:2.0:metadata", "ds": "http://www.w3.org/2000/09/xmldsig#"}


def scan_saml_metadata(xml_text: str, *, asset: str = "saml-metadata") -> list[Finding]:
    findings: list[Finding] = []
    root = ET.fromstring(xml_text)  # noqa: S314 - metadata is operator-supplied, not untrusted input
    for method in root.iter(f"{{{_NS['ds']}}}SignatureMethod"):
        algo = method.get("Algorithm", "")
        cls = classify(algo.rsplit("#", 1)[-1])
        findings.append(Finding(
            id="SAML-SIG-METHOD", area="authentication", asset=asset, algorithm=algo,
            status=cls.status,
            severity=Severity.CRITICAL if cls.status == Status.CLASSICAL_WEAK else
            severity_for(cls, long_lived=True),
            title=f"SAML signature method {algo.rsplit('#', 1)[-1]}",
            detail=cls.reason, recommendation=cls.replacement,
        ))
    for kd in root.iter(f"{{{_NS['md']}}}KeyDescriptor"):
        use = kd.get("use", "signing+encryption")
        for x in kd.iter(f"{{{_NS['ds']}}}X509Certificate"):
            der = base64.b64decode("".join((x.text or "").split()))
            for cert in load_certs(der):
                info = cert_info(cert)
                area = "authentication" if "sign" in use else "pki"
                findings.extend(cert_findings(info, asset=f"{asset} ({use})", area=area,
                                              long_lived=True))
    if not findings:
        findings.append(Finding(
            id="SAML-EMPTY", area="authentication", asset=asset, algorithm="-",
            status=Status.UNKNOWN, severity=Severity.LOW,
            title="No signing material found in SAML metadata", detail="",
            recommendation="Check the metadata file",
        ))
    return findings
