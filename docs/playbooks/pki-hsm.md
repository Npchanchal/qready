# Playbook: PKI, certificates, HSMs and DSC

## Certificates
- `qready scan certs ./certs` or `qready scan tls host` reports key algorithm, size,
  signature algorithm and expiry (PRE-03, PRE-04).
- Automate renewal (ACME). Short-lived certificates make the eventual PQ swap a config
  change instead of a project.
- Public WebPKI PQ certificates are not yet issued by browsers' trusted CAs. Test
  **ML-DSA certificates on internal CAs** (OpenSSL 3.5, BouncyCastle 1.79, EJBCA) for mTLS
  between services first (PQ-09).

## HSMs (PQ-07)
- Record every HSM in the inventory: payment HSMs (card issuance, PIN, ATM), general-purpose
  HSMs (CA keys, code signing, DB key wrapping), cloud HSM/KMS.
- Ask vendors (Thales Luna/payShield, Entrust nShield, Utimaco, Futurex, AWS CloudHSM)
  for firmware with ML-KEM/ML-DSA/LMS and the FIPS 140-3 validation timeline.
- Payment HSMs: move remaining 3DES keys to AES key blocks (TR-31/ANSI X9.143). That's
  pre-quantum hygiene and a prerequisite for anything else.

## DSC and eSign (India)
- Document signing certificates under the CCA hierarchy (eMudhra, (n)Code, Capricorn, Sify,
  etc.) and Aadhaar eSign are RSA-based today. Signed PDFs (policies, contract notes, loan
  agreements) must stay verifiable for years, which makes them **long-lived signatures**.
- Track CCA notices on PQ algorithms; plan re-signing or archival timestamps
  (RFC 3161 with a PQ-capable TSA when available) for long-retention documents.
