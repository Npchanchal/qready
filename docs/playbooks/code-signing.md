# Playbook: code, firmware and document signing

Signatures that must verify for many years face quantum risk first among signatures:
firmware in ATMs, POS terminals, IoT and cars; mobile apps; signed policy documents and
contract notes.

## Options
| Use | Algorithm | Notes |
|---|---|---|
| Firmware, boot loaders | **LMS / XMSS** (NIST SP 800-208) | Stateful hash-based, conservative, CNSA 2.0 preferred; state must never be reused, so keep it in an HSM |
| Software releases, containers | **ML-DSA-65** or hybrid ML-DSA + ECDSA/Ed25519 | Sigstore/cosign and Notation are tracking PQ support |
| Long-term documents | ML-DSA or SLH-DSA plus archival timestamps | Re-sign or re-timestamp before classical deprecation |

## Actions
1. Inventory signing keys (`area: pki`, `data_shelf_life_years` = how long signatures must
   verify).
2. Keep signing in HSMs with an agreed PQ firmware path.
3. Prototype hybrid release signing (`src/qready/pqc.py` shows ML-DSA-65+Ed25519 signing
   and verification) and measure verification time on target devices.
4. For Android/iOS apps, follow platform signing roadmaps; you cannot change these alone.
   Record them as third-party dependencies.
