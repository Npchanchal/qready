# Playbook: authorisation and access tokens (OAuth, JWT/JWS/JWE, API gateways)

## What breaks
| Token type | Quantum risk | Urgency |
|---|---|---|
| JWS signed with RS*/PS*/ES*/EdDSA | Forgery once the signing key can be derived from the JWKS | Medium: plan |
| JWE with RSA-OAEP / ECDH-ES | Recorded tokens decrypted later (PII, account numbers, KYC) | **High**: harvest now, decrypt later |
| HS256/384/512 | Quantum-safe, but every verifier can mint tokens | Hygiene |
| Opaque reference tokens | Depend on transport (TLS) only | Low |

## Fix now (PRE-06)
- Explicit `alg` allow-lists on every verifier; reject `none`; ignore `jku`/`x5u`.
- Access tokens 1 hour or less; refresh-token rotation with reuse detection.
- No tokens or signing keys in code (`qready scan code`).

## Prepare (PQ-04, PQ-06)
1. **Size test.** ML-DSA-65 signatures are 3,309 bytes; a typical JWT grows from ~600 bytes
   to ~4.7 KB (`qready pqc sizes`). That breaks 4 KB cookies and some gateway/WAF header
   limits (nginx `large_client_header_buffers`, AWS ALB 16 KB, Akamai, Apigee, Kong).
2. **Browser sessions:** move to opaque session IDs or reference tokens with server-side
   introspection, which avoids the size problem entirely.
3. **Service-to-service:** keep JWTs but test with real ML-DSA tokens:
   ```bash
   qready pqc keygen --out keys/
   TOKEN=$(qready pqc sign keys/<kid>.key.json --claims '{"sub":"svc-a","scope":"payments"}')
   curl -H "Authorization: Bearer $TOKEN" https://gateway.internal/test
   ```
4. **JWE:** keep PII out of tokens; for encrypted tokens, plan hybrid ML-KEM key management
   when your JOSE library supports it.
5. **Libraries:** `qready scan deps` lists JWT libraries; track their ML-DSA support.

Open banking, Account Aggregator (Sahamati) and broker trading APIs (OAuth) count as
**partner-exposed** in the inventory, so their findings get higher urgency.
