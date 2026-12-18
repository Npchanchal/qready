"""Source and configuration scanner. Runs locally only; code never leaves the machine."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from qready.algorithms import Status, classify
from qready.findings import Finding, Severity, severity_for

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target",
             ".tox", ".mypy_cache", ".ruff_cache", ".pytest_cache", "vendor", ".gradle", ".idea",
             ".next", "coverage"}
TEXT_SUFFIXES = {
    ".java", ".kt", ".scala", ".groovy", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".go", ".cs", ".rb", ".php", ".rs", ".c", ".cc", ".cpp", ".h", ".swift", ".dart",
    ".yaml", ".yml", ".json", ".toml", ".ini", ".conf", ".cfg", ".properties", ".xml",
    ".env", ".sh", ".bash", ".ps1", ".tf", ".hcl", ".pem", ".key", ".gradle", ".config",
}
TEXT_NAMES = {"Dockerfile", "nginx.conf", "httpd.conf", "ssl.conf", "sshd_config", "ssh_config",
              "Makefile", "Jenkinsfile", "openssl.cnf"}
MAX_BYTES = 2_000_000


@dataclass(frozen=True)
class Pattern:
    id: str
    regex: re.Pattern[str]
    area: str
    algorithm: str | None = None  # None: classify the first capture group
    title: str = ""


def P(id: str, rx: str, area: str, algorithm: str | None = None, title: str = "") -> Pattern:  # noqa: N802
    return Pattern(id, re.compile(rx, re.I), area, algorithm, title)


PATTERNS: list[Pattern] = [
    # Java / Kotlin JCA
    P("JCA", r"""(?:KeyPairGenerator|Signature|Cipher|KeyAgreement|MessageDigest|KeyFactory)"""
      r"""\.getInstance\(\s*"([^"]+)\"""", "code"),
    P("JAVA-KEYTOOL", r"keytool\b[^\n]*-keyalg\s+(\w+)", "pki"),
    # Python
    P("PY-RSA", r"rsa\.generate_private_key|Crypto\.PublicKey\s+import\s+RSA|RSA\.generate\(",
      "code", "RSA"),
    P("PY-EC", r"ec\.generate_private_key|ECDSA\(|ec\.SECP\d+R1", "code", "ECDSA"),
    P("PY-ED", r"Ed25519PrivateKey|Ed448PrivateKey", "code", "Ed25519"),
    P("PY-X25519", r"X25519PrivateKey|X448PrivateKey", "code", "X25519"),
    P("PY-HASH", r"hashlib\.(md5|sha1)\b", "code"),
    P("PY-DES", r"\b(DES3|TripleDES|DES)\.new\(|algorithms\.(TripleDES)", "code", "3DES"),
    # JWT libraries (Python, JS, Java, .NET, Go)
    P("JWT-ALG", r"""\balgorithms?\s*[:=]\s*\[?\s*['"]((?:RS|PS|ES|HS)\d{3}|EdDSA|none)['"]""",
      "access-tokens"),
    P("JWT-ALG-CFG", r"""(?:signing[-_]?alg(?:orithm)?|jwt[-_.]?alg(?:orithm)?|"""
      r"""id_token_signed_response_alg|token[-_]?signing[-_]?alg)\s*[:=]\s*['"]?((?:RS|PS|ES|HS)\d{3}|EdDSA)""",
      "access-tokens"),
    P("GO-JWT", r"jwt\.SigningMethod((?:RS|PS|ES|HS)\d{3}|EdDSA)", "access-tokens"),
    P("NET-JWT", r"SecurityAlgorithms\.(RsaSha256|RsaSha512|EcdsaSha256|HmacSha256|RsaSsaPssSha256)",
      "access-tokens"),
    # Node.js
    P("NODE-KEYGEN", r"""generateKeyPair(?:Sync)?\(\s*['"](rsa|rsa-pss|ec|ed25519|ed448|x25519|dsa|dh)['"]""",
      "code"),
    P("NODE-HASH", r"""createHash\(\s*['"](md5|sha1)['"]""", "code"),
    P("NODE-CIPHER", r"""createCipheriv\(\s*['"]([\w-]+)['"]""", "data-at-rest"),
    P("WEBCRYPTO", r"""name\s*:\s*['"](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)['"]""",
      "code"),
    # Go
    P("GO-KEYGEN", r"\b(rsa|ecdsa|ed25519|ecdh)\.GenerateKey\b", "code"),
    P("GO-HASH", r"\b(md5|sha1)\.(?:New|Sum)\b", "code"),
    P("GO-TLSVER", r"tls\.Version(TLS10|TLS11|SSL30)", "transport"),
    # .NET
    P("NET-CRYPTO", r"\b(RSACryptoServiceProvider|RSA\.Create|ECDsa\.Create|ECDiffieHellman\.Create|"
      r"MD5\.Create|SHA1\.Create|TripleDES\.Create|DSA\.Create)\b", "code"),
    # Server / TLS configuration
    P("NGINX-PROTO", r"ssl_protocols\s+[^;]*\b(TLSv1(?:\.1)?|SSLv3)\b(?!\.[23])", "transport"),
    P("APACHE-PROTO", r"SSLProtocol\s+[^\n]*(?<![-!])\+?\b(TLSv1(?:\.1)?|SSLv3)\b(?!\.[23])",
      "transport"),
    P("SPRING-PROTO", r"enabled-protocols\s*[:=]\s*[^\n]*\b(TLSv1(?:\.1)?)\b(?!\.[23])", "transport"),
    P("TLS-CIPHERS-WEAK", r"(?:ssl_ciphers|SSLCipherSuite|ciphers)\s*[:=]?\s*[^\n]*\b(RC4|3DES|DES-CBC3|MD5|EXPORT|NULL)\b",
      "transport"),
    P("TLS-GROUPS", r"(?:ssl_ecdh_curve|Groups|CurvePreferences|curves?)\s*[:=]?\s*([^\n;]*"
      r"\b(?:X25519MLKEM768|SecP256r1MLKEM768|X25519Kyber768Draft00|X25519|prime256v1|secp384r1)\b[^\n;]*)",
      "transport"),
    P("SSHD-KEX", r"^\s*KexAlgorithms\s+([^\n]+)", "transport"),
    # Key generation scripts
    P("OPENSSL-GEN", r"openssl\s+(?:genrsa|req\b[^\n]*-newkey\s+rsa|genpkey\b[^\n]*RSA)", "pki", "RSA"),
    P("OPENSSL-EC", r"openssl\s+(?:ecparam|genpkey\b[^\n]*EC)", "pki", "ECDSA"),
    P("SSH-KEYGEN", r"ssh-keygen\b[^\n]*-t\s+(rsa|dsa|ecdsa|ed25519)", "authentication"),
    # Positive PQC signals
    P("PQC-LIB", r"\b(liboqs|oqs\.|ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA|Kyber\d*|Dilithium\d*|"
      r"MLKEM768|X25519MLKEM768|pqcrypto|noble/post-quantum)\b", "code"),
]

PRIVATE_KEY = re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
JWT_LITERAL = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")

# Indian ecosystem integrations whose cryptography the bank/insurer does not control.
THIRD_PARTY = {
    "UIDAI / Aadhaar eKYC & auth": r"\b(uidai|aadhaar|auth\.uidai|ekyc)\b",
    "NPCI (UPI / IMPS / RuPay / NACH)": r"\b(npci|upi[_-]?(?:psp|switch|collect)|imps|rupay|nach)\b",
    "eSign / DSC (CCA-licensed CA)": r"\b(esign|e-sign|esp[_-]?api|dsc[_-]?token|emudhra|ncode|capricorn|sify[_-]?ca)\b",
    "HSM / PKCS#11": r"\b(pkcs11|pkcs#11|safenet|luna|thales|nshield|cloudhsm|utimaco)\b",
    "SWIFT / SFMS / RTGS / NEFT": r"\b(swift[_-]?(?:alliance|net|gpi|mt|mx)|sfms|rtgs|neft|idrbt)\b",
    "Depositories & exchanges (NSDL/CDSL/NSE/BSE)": r"\b(nsdl|cdsl|nse[_-]?(?:api|fo|cm)|bse[_-]?(?:api|star))\b",
    "CKYC / DigiLocker / Account Aggregator": r"\b(ckyc|cersai|digilocker|account[_-]?aggregator|sahamati)\b",
    "GSTN / ITD / MCA": r"\b(gstn|gsp[_-]?api|traces|incometax\.gov)\b",
}
THIRD_PARTY_RX = {k: re.compile(v, re.I) for k, v in THIRD_PARTY.items()}


def _iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".cache")]
        for name in filenames:
            p = Path(dirpath) / name
            if p.suffix.lower() in TEXT_SUFFIXES or name in TEXT_NAMES or name.startswith(".env"):
                try:
                    if p.stat().st_size <= MAX_BYTES:
                        yield p
                except OSError:
                    continue


def scan_code(root: str | Path) -> list[Finding]:
    root = Path(root)
    hits: dict[tuple[str, str, str], dict] = {}
    third: dict[str, list[str]] = {}
    findings: list[Finding] = []

    for path in _iter_files(root):
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        rel = str(path.relative_to(root)) if root.is_dir() else path.name

        if PRIVATE_KEY.search(text) and "test" not in rel.lower() and "example" not in rel.lower():
            findings.append(Finding(
                id="CODE-PRIVATE-KEY", area="pki", asset=rel, algorithm="private key",
                status=Status.CLASSICAL_WEAK, severity=Severity.CRITICAL,
                title="Private key committed to the repository",
                detail="Anyone with repository access can impersonate this key today.",
                recommendation="Revoke and rotate the key, purge git history, move keys to an HSM or vault",
            ))
        if JWT_LITERAL.search(text):
            findings.append(Finding(
                id="CODE-JWT-LITERAL", area="access-tokens", asset=rel, algorithm="JWT",
                status=Status.UNKNOWN, severity=Severity.MEDIUM,
                title="Hard-coded bearer token found",
                detail="Tokens in source can be replayed until they expire.",
                recommendation="Remove from source; rotate signing keys if the token is long-lived",
            ))

        for pat in PATTERNS:
            for m in pat.regex.finditer(text):
                raw = pat.algorithm or (m.group(1) if m.groups() else m.group(0))
                lineno = text.count("\n", 0, m.start()) + 1
                if pat.id in ("SSHD-KEX", "TLS-GROUPS"):
                    algs = [a for a in re.split(r"[\s,:\[\]{}\"'().]+", raw) if a]
                    known = [a for a in algs if classify(a).status != Status.UNKNOWN] or algs or [raw]
                    raw = next((a for a in known if classify(a).status == Status.HYBRID), known[0])
                key = (pat.id, raw.strip(), rel)
                entry = hits.setdefault(key, {"pat": pat, "lines": []})
                if len(entry["lines"]) < 10:
                    entry["lines"].append(lineno)

        for label, rx in THIRD_PARTY_RX.items():
            if rx.search(text):
                third.setdefault(label, [])
                if len(third[label]) < 15:
                    third[label].append(rel)

    for (pid, raw, rel), entry in sorted(hits.items()):
        pat: Pattern = entry["pat"]
        cls = classify(raw)
        if cls.status == Status.UNKNOWN and pid != "PQC-LIB":
            continue
        status = cls.status
        if pid == "PQC-LIB" and cls.status == Status.UNKNOWN:
            status = Status.QUANTUM_SAFE
        sev = Severity.INFO if status in (Status.QUANTUM_SAFE, Status.HYBRID) else \
            severity_for(cls, long_lived=pat.area in ("pki", "data-at-rest", "access-tokens"),
                         exposed=pat.area == "transport")
        findings.append(Finding(
            id=f"CODE-{pid}", area=pat.area, asset=f"{rel}:{entry['lines'][0]}", algorithm=raw,
            status=status, severity=sev,
            title=f"{cls.name if cls.status != Status.UNKNOWN else raw} used in {rel}",
            detail=f"{cls.reason}. Lines: {', '.join(map(str, entry['lines']))}",
            recommendation=cls.replacement,
            evidence={"file": rel, "lines": entry["lines"], "pattern": pid},
        ))

    for label, files in sorted(third.items()):
        findings.append(Finding(
            id="CODE-THIRD-PARTY", area="third-party", asset=label, algorithm="external",
            status=Status.UNKNOWN, severity=Severity.MEDIUM,
            title=f"Integration with {label}",
            detail=("Cryptography on this link is set by the counterparty or regulator-run "
                    f"infrastructure. Found in: {', '.join(files[:8])}"),
            recommendation=("Record in the crypto inventory; ask the counterparty for its PQC "
                            "roadmap and test windows; keep this interface crypto-agile"),
            evidence={"files": files},
        ))
    return findings
