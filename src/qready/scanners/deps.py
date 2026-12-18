"""Dependency scanner: is the crypto stack capable of post-quantum algorithms?"""

from __future__ import annotations

import json
import re
from pathlib import Path

from qready.algorithms import Status
from qready.findings import Finding, Severity
from qready.scanners.code import SKIP_DIRS


def _ver(text: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", text)
    return tuple(int(n) for n in nums[:3]) if nums else ()


# (name regex, min version for PQC, what the min version brings)
LIBS: list[tuple[str, re.Pattern[str], tuple[int, ...] | None, str]] = [
    ("OpenSSL", re.compile(r"\bopenssl[=@:\s\"-]*v?(\d+\.\d+(?:\.\d+)?)", re.I), (3, 5),
     "OpenSSL 3.5 adds ML-KEM, ML-DSA, SLH-DSA and default X25519MLKEM768"),
    ("BouncyCastle", re.compile(r"(?:bcprov|bcpkix|bctls)[\s\S]{0,80}?(\d+\.\d+(?:\.\d+)?)", re.I), (1, 79),
     "BouncyCastle 1.79 ships final ML-KEM/ML-DSA/SLH-DSA"),
    ("Go toolchain", re.compile(r"^go\s+(\d+\.\d+(?:\.\d+)?)\s*$", re.M), (1, 24),
     "Go 1.24 crypto/tls enables X25519MLKEM768 by default and adds crypto/mlkem"),
    ("Java release", re.compile(r"(?:<java\.version>|<maven\.compiler\.(?:release|target)>|"
                                r"sourceCompatibility\s*=\s*['\"]?|JavaVersion\.VERSION_)(\d+)", re.I),
     (24,), "JDK 24 adds ML-KEM (JEP 496) and ML-DSA (JEP 497)"),
    ("Node.js", re.compile(r"\"node\"\s*:\s*\"[^\d]*(\d+)", re.I), None,
     "Node builds linked against OpenSSL 3.5+ negotiate X25519MLKEM768; check process.versions.openssl"),
]

POSITIVE = re.compile(
    r"\b(liboqs|oqs-provider|liboqs-python|pqcrypto|@noble/post-quantum|mlkem|crystals-kyber|"
    r"cloudflare/circl|aws-lc|boringssl|bc-fips|wolfssl)\b", re.I)
TOKEN_LIBS = re.compile(
    r"\b(pyjwt|python-jose|authlib|jsonwebtoken|jose|nimbus-jose-jwt|java-jwt|jjwt|golang-jwt|"
    r"System\.IdentityModel\.Tokens\.Jwt|Microsoft\.IdentityModel|spring-security-oauth2|keycloak)\b",
    re.I)
MANIFESTS = {"requirements.txt", "requirements-dev.txt", "pyproject.toml", "Pipfile", "poetry.lock",
             "package.json", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "Dockerfile",
             "Cargo.toml", "Gemfile", "composer.json", "packages.config"}


def _manifests(root: Path):
    if root.is_file():
        yield root
        return
    for p in root.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.is_file() and (p.name in MANIFESTS or p.suffix == ".csproj"):
            yield p


def scan_deps(root: str | Path) -> list[Finding]:
    root = Path(root)
    findings: list[Finding] = []
    seen_token_libs: set[str] = set()
    for path in _manifests(root):
        rel = str(path.relative_to(root)) if root.is_dir() else path.name
        text = path.read_text(errors="ignore")
        if path.name == "package.json":
            try:
                pkg = json.loads(text)
                text = json.dumps({k: pkg.get(k) for k in
                                   ("dependencies", "devDependencies", "engines")}, indent=1)
            except json.JSONDecodeError:
                pass
        for name, rx, minimum, note in LIBS:
            for m in rx.finditer(text):
                v = _ver(m.group(1))
                if minimum is None:
                    status, sev, title = Status.UNKNOWN, Severity.LOW, f"{name} {m.group(1)}: verify"
                elif v and v < minimum:
                    status, sev = Status.QUANTUM_VULNERABLE, Severity.MEDIUM
                    title = f"{name} {m.group(1)} predates PQC support"
                else:
                    status, sev = Status.QUANTUM_SAFE, Severity.INFO
                    title = f"{name} {m.group(1)} is PQC-capable"
                findings.append(Finding(
                    id="DEP-CRYPTO-LIB", area="dependencies", asset=rel,
                    algorithm=f"{name} {m.group(1)}", status=status, severity=sev, title=title,
                    detail=note,
                    recommendation="Upgrade to the PQC-capable version" if
                    status == Status.QUANTUM_VULNERABLE else "Keep current",
                ))
                break
        for m in POSITIVE.finditer(text):
            findings.append(Finding(
                id="DEP-PQC-LIB", area="dependencies", asset=rel, algorithm=m.group(1),
                status=Status.QUANTUM_SAFE, severity=Severity.INFO,
                title=f"PQC-capable library {m.group(1)}", detail="Post-quantum building block present",
                recommendation="Keep; prefer FIPS-validated builds for regulated workloads",
            ))
            break
        for m in TOKEN_LIBS.finditer(text):
            lib = m.group(1).lower()
            if lib in seen_token_libs:
                continue
            seen_token_libs.add(lib)
            findings.append(Finding(
                id="DEP-TOKEN-LIB", area="access-tokens", asset=rel, algorithm=m.group(1),
                status=Status.UNKNOWN, severity=Severity.LOW,
                title=f"Token library {m.group(1)}",
                detail="JOSE/JWT libraries need ML-DSA support before tokens can migrate.",
                recommendation="Track the library's ML-DSA (JOSE 'ML-DSA-65') roadmap; keep alg allow-lists explicit",
            ))
    return findings
