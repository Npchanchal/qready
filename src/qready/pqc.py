"""Post-quantum migration toolkit: self-test, experimental ML-DSA tokens, size planning.

Tokens use JOSE-style compact serialisation with alg "ML-DSA-65" (as in the IETF JOSE/COSE
ML-DSA draft) or the qready-specific hybrid "ML-DSA-65+Ed25519". Key and token formats are
EXPERIMENTAL and not guaranteed to interoperate with other implementations.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto import InvalidSignatureError
from pqcrypto.kem import ml_kem_768
from pqcrypto.sign import ml_dsa_65

ALG_PQ = "ML-DSA-65"
ALG_HYBRID = "ML-DSA-65+Ed25519"
ED_SIG_LEN = 64


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _raw(key: Ed25519PrivateKey | Ed25519PublicKey) -> bytes:
    if isinstance(key, Ed25519PrivateKey):
        return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                 serialization.NoEncryption())
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


# ---------------------------------------------------------------- self-test

def selftest() -> dict[str, Any]:
    out: dict[str, Any] = {}
    t = time.perf_counter()
    pk, sk = ml_kem_768.keygen()
    ct, ss1 = ml_kem_768.encaps(pk)
    ss2 = ml_kem_768.decaps(sk, ct)
    out["ml_kem_768"] = {"ok": ss1 == ss2, "public_key": len(pk), "ciphertext": len(ct),
                         "ms": round((time.perf_counter() - t) * 1000, 2)}

    # Hybrid X25519 + ML-KEM-768 shared secret, as in X25519MLKEM768 (concatenate, then KDF).
    t = time.perf_counter()
    a, b = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    ecdh = a.exchange(b.public_key())
    hybrid = HKDF(hashes.SHA256(), 32, None, b"qready-hybrid-demo").derive(ss1 + ecdh)
    out["hybrid_x25519_mlkem768"] = {"ok": len(hybrid) == 32, "client_share": 32 + len(pk),
                                     "server_share": 32 + len(ct),
                                     "ms": round((time.perf_counter() - t) * 1000, 2)}

    t = time.perf_counter()
    dpk, dsk = ml_dsa_65.keygen()
    msg = b"qready self-test"
    sig = ml_dsa_65.sign(dsk, msg)
    ok = True
    try:
        ml_dsa_65.verify(dpk, msg, sig)
    except InvalidSignatureError:
        ok = False
    tampered_rejected = False
    try:
        ml_dsa_65.verify(dpk, msg + b"!", sig)
    except InvalidSignatureError:
        tampered_rejected = True
    out["ml_dsa_65"] = {"ok": ok and tampered_rejected, "public_key": len(dpk),
                        "signature": len(sig), "ms": round((time.perf_counter() - t) * 1000, 2)}
    out["all_ok"] = all(v["ok"] for v in out.values() if isinstance(v, dict))
    return out


# ---------------------------------------------------------------- keys

def keygen(out_dir: str | Path, *, hybrid: bool = True, kid: str | None = None) -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    pk, sk = ml_dsa_65.keygen()
    kid = kid or hashlib.sha256(pk).hexdigest()[:16]
    alg = ALG_HYBRID if hybrid else ALG_PQ
    public: dict[str, Any] = {"kty": "AKP", "alg": alg, "kid": kid, "pub": b64u(pk),
                              "x-qready": "experimental"}
    private = dict(public, priv=b64u(sk))
    if hybrid:
        ed = Ed25519PrivateKey.generate()
        public["ed25519_pub"] = b64u(_raw(ed.public_key()))
        private["ed25519_pub"] = public["ed25519_pub"]
        private["ed25519_priv"] = b64u(_raw(ed))
    pub_path, priv_path = out / f"{kid}.pub.json", out / f"{kid}.key.json"
    pub_path.write_text(json.dumps({"keys": [public]}, indent=2) + "\n")
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(private, indent=2) + "\n")
    return {"public": pub_path, "private": priv_path}


def _load_key(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text())
    return data["keys"][0] if "keys" in data else data


# ---------------------------------------------------------------- tokens

def sign_token(claims: dict[str, Any], private_key: str | Path, *, ttl: int = 900) -> str:
    key = _load_key(private_key)
    now = int(time.time())
    claims = {"iat": now, "exp": now + ttl, **claims}
    header = {"alg": key["alg"], "typ": "JWT", "kid": key["kid"]}
    signing_input = f"{b64u(json.dumps(header, separators=(',', ':')).encode())}." \
                    f"{b64u(json.dumps(claims, separators=(',', ':')).encode())}".encode()
    sig = ml_dsa_65.sign(unb64u(key["priv"]), signing_input)
    if key["alg"] == ALG_HYBRID:
        ed = Ed25519PrivateKey.from_private_bytes(unb64u(key["ed25519_priv"]))
        sig += ed.sign(signing_input)
    return f"{signing_input.decode()}.{b64u(sig)}"


def verify_token(token: str, public_key: str | Path, *, leeway: int = 30) -> dict[str, Any]:
    key = _load_key(public_key)
    h64, p64, s64 = token.split(".")
    header = json.loads(unb64u(h64))
    if header.get("alg") != key["alg"]:
        raise ValueError(f"alg mismatch: token {header.get('alg')} vs key {key['alg']}")
    if header.get("kid") and header["kid"] != key["kid"]:
        raise ValueError("kid mismatch")
    signing_input, sig = f"{h64}.{p64}".encode(), unb64u(s64)
    if key["alg"] == ALG_HYBRID:
        sig, ed_sig = sig[:-ED_SIG_LEN], sig[-ED_SIG_LEN:]
        Ed25519PublicKey.from_public_bytes(unb64u(key["ed25519_pub"])).verify(ed_sig, signing_input)
    ml_dsa_65.verify(unb64u(key["pub"]), signing_input, sig)
    claims = json.loads(unb64u(p64))
    if "exp" in claims and time.time() > claims["exp"] + leeway:
        raise ValueError("token expired")
    return claims


# ---------------------------------------------------------------- size planning

# (public key bytes, signature bytes). Sizes from FIPS 204/205 and the FN-DSA submission.
SIG_SIZES: dict[str, tuple[int, int]] = {
    "RS256 (RSA-2048)": (256, 256),
    "RS256 (RSA-3072)": (384, 384),
    "ES256 (P-256)": (64, 64),
    "EdDSA (Ed25519)": (32, 64),
    "ML-DSA-44": (1312, 2420),
    "ML-DSA-65": (1952, 3309),
    "ML-DSA-87": (2592, 4627),
    "ML-DSA-65+Ed25519 (hybrid)": (1984, 3373),
    "FN-DSA-512 (Falcon, draft)": (897, 666),
    "SLH-DSA-SHA2-128s": (32, 7856),
}
COOKIE_LIMIT = 4096


def token_sizes(claims: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    claims = claims or {"iss": "https://auth.examplebank.in", "sub": "cust-00012345",
                        "aud": "netbanking", "scope": "accounts:read payments:write",
                        "iat": 1_800_000_000, "exp": 1_800_000_900}
    body = b64u(json.dumps(claims, separators=(",", ":")).encode())
    rows = []
    for name, (pk, sig) in SIG_SIZES.items():
        header = b64u(json.dumps({"alg": name.split(" ")[0], "typ": "JWT", "kid": "k1"},
                                 separators=(",", ":")).encode())
        size = len(header) + 1 + len(body) + 1 + len(b64u(b"\0" * sig))
        rows.append({"algorithm": name, "public_key_bytes": pk, "signature_bytes": sig,
                     "token_bytes": size, "fits_cookie": size + 20 < COOKIE_LIMIT,
                     "fits_8k_header": size + 7 < 8192})
    return rows
