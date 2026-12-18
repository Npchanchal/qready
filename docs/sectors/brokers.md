# Sector guide: stock brokers, depository participants, AMCs and market intermediaries

Sector: `broker`. Controls: GOV, PRE, PQ, **BRK-01** (exchange/depository links), **AAD-01**.

SEBI's CSCRF (August 2024) refers to cryptographic inventory and PQC prioritisation, partly
as indicative guidance. Check which items are mandatory for your regulated-entity
category (MII, qualified RE, mid-size, small).

## Where the crypto is
| System | Exposure | Notes |
|---|---|---|
| Trading app / web terminal | internet | Many brokers sit behind CDNs that already offer hybrid ML-KEM; verify with `qready scan tls` |
| Trading APIs (OAuth access tokens) | internet | Tokens are short-lived (good). Plan ML-DSA size impact for algo-trading clients |
| Exchange connectivity (NSE/BSE, leased line + TLS) | partner | Exchange-driven; track circulars |
| Depository (NSDL/CDSL), eDIS/TPIN | partner | Counterparty roadmaps |
| Contract notes, statements (signed PDFs) | internet | Long-lived signatures (8+ years retention) |
| Back-office SFTP to RTAs, banks, clearing | partner | SSH `mlkem768x25519` (OpenSSH 9.9+) is an easy win |

## First steps
```bash
qready init-inventory --sector broker
qready assess --sector broker -t trade.yourbroker.in --ssh sftp.yourbroker.in \
  --code ./oms -i qready-inventory.yaml
```
