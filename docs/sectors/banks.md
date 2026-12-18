# Sector guide: banks, co-operative banks, NBFCs and payment companies

Sectors: `bank`, `coop-bank`, `nbfc`, `payments`.
Controls: GOV-01..05, PRE-01..06, PQ-01..10, **BNK-01** (payment rails), **AAD-01** (UIDAI/eSign).

## Why banks are early
- Account, transaction and KYC data stays sensitive for 8–10+ years (retention rules), so
  Mosca's inequality is already violated for most links when planning around 2030–2035.
- The DST roadmap flags BFSI for acceleration; RBI's Q-SAFE committee covers CBOM and crypto
  agility; CERT-In's December 2026 advisory asks for inventories and time-bound plans.
  (Verify the current status of each in the [regulatory map](../regulatory-map.md).)

## Where the crypto is
| System | Typical crypto | Exposure | First move |
|---|---|---|---|
| Internet/mobile banking edge | ECDHE + RSA/ECDSA certs | internet | Hybrid ML-KEM at CDN/WAF (some Indian banks already do) |
| Mobile app ↔ API | TLS + pinned certs + JWT | internet | Check pinning survives cert changes; token size test |
| IdP / customer login | RS256 tokens, SAML | internet | Vendor ML-DSA roadmap; dual JWKS plan |
| Core banking (Finacle, BaNCS, Flexcube…) | TLS 1.2 links, DB TDE | internal | Inventory, vendor roadmap, internal TLS upgrade |
| Card issuance, ATM, POS HSMs | 3DES/AES, RSA | internal/partner | TR-31 AES key blocks; HSM firmware plan |
| NPCI (UPI, IMPS, NACH, RuPay) | RSA/ECDHE, PKI | partner | Ask NPCI for PQ timelines; keep interface crypto-agile |
| SWIFT, SFMS (RTGS/NEFT) | PKI, HSM-backed | partner | Track SWIFT PKI and IDRBT plans |
| UIDAI eKYC/auth, eSign | RSA PID encryption, signed XML | partner | Track UIDAI/CCA notices (deadline may move earlier) |
| Account Aggregator, open banking | OAuth/JWS/JWE | partner | JWE is HNDL-exposed; minimise PII in tokens |
| Branch/DR VPNs | IKEv2 DH groups | partner | RFC 9370 hybrid IKEv2 when vendors ship it |

## 90-day plan
1. `qready assess --sector bank` on all internet hosts, IdPs and main repos; fill
   `qready init-inventory --sector bank`.
2. Fix pre-quantum findings (legacy TLS, SHA-1, 3DES, RSA-1024, committed keys).
3. Turn on hybrid ML-KEM at the edge; verify with `qready scan tls`.
4. Send PQ questionnaires to CBS, HSM, IdP, CDN, switch and payment-rail counterparties (GOV-04).
5. Present the CBOM, scores and roadmap to the IT strategy committee / board (GOV-02, GOV-03).
