# Sector guide: life, general and health insurers

Sector: `insurer`. Controls: GOV, PRE, PQ, **INS-01** (policyholder/health data HNDL),
**AAD-01** (eKYC).

## Why insurers have the longest horizon
Life policies run 20–40 years, and health and claims data stays sensitive for life. With
`data_shelf_life_years: 30` almost every quantum-vulnerable link is already "Mosca overdue",
whatever threat year you assume. Encrypted data copied today is the risk.

IRDAI's Information and Cyber Security Guidelines 2026 include a cryptographic inventory
control (verify clause and timeline). qready's CBOM export (`cbom.cdx.json`) is designed to
serve as that inventory.

## Where the crypto is
| System | Exposure | Notes |
|---|---|---|
| Customer portal, agent/POSP apps | internet | Hybrid ML-KEM at the edge first |
| Policy admin, claims, underwriting DBs | internal | AES-256 at rest; check RSA-wrapped keys and backups |
| TPAs, hospitals, cashless networks | partner | Highest HNDL exposure: health data over partner TLS/SFTP |
| Bima Sugam, Insurance Information Bureau, IRDAI portals | partner | Counterparty roadmaps (GOV-04) |
| Signed policy documents (DSC) | internet | Long-lived signatures; see [code & document signing](../playbooks/code-signing.md) |
| Aadhaar/CKYC onboarding | partner | Track UIDAI and CERSAI changes |

## First steps
```bash
qready init-inventory --sector insurer
qready assess --sector insurer -t portal.yourinsurer.in --oidc https://login.yourinsurer.in \
  --code ./claims-service -i qready-inventory.yaml
```
