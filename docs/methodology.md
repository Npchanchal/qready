# Methodology and scoring

## Classification
Every algorithm is classified by `src/qready/algorithms.py`:

| Status | Meaning | Examples |
|---|---|---|
| `classical-weak` | Exploitable today | MD5, SHA-1, DES/3DES, RC4, TLS ≤ 1.1, RSA < 2048, DSA, `alg=none` |
| `quantum-vulnerable` | Broken by Shor's algorithm | RSA, ECDSA, EdDSA, ECDH/X25519, finite-field DH |
| `hybrid` | Classical + PQ; safe if either holds | X25519MLKEM768, mlkem768x25519-sha256, sntrup761x25519 |
| `quantum-safe` | PQ or adequate symmetric | ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, AES-256, SHA-384 |

## Severity
- **Critical:** classically weak and exposed (internet/partner), committed private keys,
  `alg=none`, expired certificates.
- **High:** quantum-vulnerable *key exchange or encryption* on exposed links (harvest now,
  decrypt later), quantum-vulnerable signatures protecting long-lived artefacts, Mosca-overdue
  inventory items.
- **Medium:** quantum-vulnerable signatures (forgery only once a quantum computer exists),
  token-size breakage, third-party dependencies.
- **Low / info:** unknowns and positive findings.

## Mosca's theorem (inventory)
`slack = threat_year − (current_year + data_shelf_life + migration_time)`.
Negative slack means data protected today will still be sensitive when it can be decrypted.
`quantum_threat_year` defaults to 2032 as a planning assumption, not a prediction; set your
own in the inventory.

## Controls and scores
Each control in `src/qready/data/controls.yaml` is `pass`, `partial`, `fail` or
`not-assessed` based on findings (glob-matched IDs, statuses, optional algorithm or asset
patterns) or governance answers. Phase score = weighted share of assessed controls passing
(partial counts as half). Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, otherwise E. Coverage
(assessed/total) is shown next to every score, so read a high score with low coverage as
"not yet measured", not "safe".

## Hybrid TLS detection
Python's `ssl` module cannot report the negotiated group, so qready runs
`openssl s_client -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:…`
with OpenSSL 3.5+ and parses the negotiated group. Without OpenSSL 3.5 the result is
reported as unknown instead of guessed.
