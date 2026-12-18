# Playbook: data at rest

Symmetric encryption is not broken by quantum computers. Grover's algorithm at best halves
effective key strength, so **AES-256 stays safe**; AES-128 is acceptable today, but CNSA 2.0
requires AES-256.

The quantum risk at rest is the **key wrapping**:
- Data keys (DEKs) wrapped with RSA or ECDH (envelope encryption, PGP, S/MIME, backup tools)
  can be unwrapped later by a quantum attacker who copied the ciphertext.
- Backups and archives (KYC, Aadhaar vault, statements, health records) are copied widely
  and kept for 8 to 30 years, which makes them classic harvest-now-decrypt-later targets.

## Actions
1. Inventory stores with `area: data-at-rest`, including shelf life and how keys are wrapped.
2. Use AES-256-GCM for new data; re-encrypt long-lived archives on rotation.
3. Prefer KMS/HSM symmetric key hierarchies (AES key wrap) over RSA-wrapped DEKs.
4. Where public-key wrapping is required (multi-party, offline recipients), plan hybrid
   ML-KEM (e.g. HPKE with ML-KEM, OpenPGP PQC drafts) and track vendor support.
5. `qready scan code` flags DES/3DES/RC4/ECB and `createCipheriv` misuse.
