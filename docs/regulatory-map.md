# Indian regulatory references for quantum readiness (unofficial)

> **Unofficial planning notes, compiled December 2026.** qready is independent and is not
> affiliated with or endorsed by any regulator, government body or organisation listed here.
> These summaries are **not legal, regulatory or compliance advice**, may be incomplete,
> inaccurate or out of date, and do not state what any organisation is required to do.
> Items marked *verify* could not be confirmed. Always read the current official text and
> take advice before relying on any entry.

| Reference | Who | What it means for crypto | qready controls |
|---|---|---|---|
| **CERT-In advisory CIAD-2026-0063** (4 Dec 2026) | All organisations | Inventory cryptography, prioritise quantum-vulnerable systems, set time-bound migration plans | GOV-01, GOV-03, PQ-* |
| **DST / National Quantum Mission PQC roadmap** (May 2026) | All; BFSI accelerated | Foundations 2027 → high-priority systems 2028 → CII 2029 → wider enterprises 2033 (*verify final dates*) | Roadmap phases |
| **RBI Q-SAFE expert committee** (constituted 25 May 2026) | Banks, NBFCs, payment system operators | Scope includes CBOM and crypto agility; no binding circular yet (*verify*) | GOV-01, GOV-05, BNK-01 |
| **RBI Master Direction on IT Governance, Risk, Controls and Assurance** (Nov 2023) | Regulated entities | Cryptographic controls, key management, secure configuration | PRE-01..06 |
| **IRDAI Information and Cyber Security Guidelines 2026** (6 Apr 2026) | Insurers, intermediaries | Cryptographic inventory control, compliance from the current financial year (*verify clause*) | GOV-01, INS-01 |
| **SEBI CSCRF** (20 Aug 2024) | MIIs, brokers, DPs, AMCs, RTAs | Mentions crypto inventory and PQC prioritisation; parts indicative (*verify for your RE category*) | GOV-01, BRK-01 |
| **DPDP Act 2023 and Rules** | Data fiduciaries | Reasonable security safeguards including encryption (*verify rule wording*) | PQ-06, PQ-07 |
| **UIDAI AUA/KUA specifications** | eKYC/auth users | RSA-based PID encryption and signed responses; earlier PQC deadline reported under consideration (*verify*) | AAD-01 |
| **NIST FIPS 203/204/205** (Aug 2024) | Global reference | ML-KEM, ML-DSA, SLH-DSA standards | PQ-* |
| **NIST IR 8547** (draft, Nov 2024) | Global reference | Quantum-vulnerable algorithms deprecated after 2030, disallowed after 2035 | Algorithm catalogue |
| **NSA CNSA 2.0** | US NSS; vendors | PQ for new acquisitions from 2027; AES-256, SHA-384, LMS/XMSS | Reference |

## How to use this in an audit
1. Run `qready assess` and keep `report.json`, `report.html` and `cbom.cdx.json` as evidence.
2. Map failing controls to the references above in your risk register.
3. Re-run quarterly (or in CI) and track the pre-quantum, post-quantum and governance scores.
