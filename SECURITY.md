# Security policy

## Reporting a vulnerability
Please report vulnerabilities privately via GitHub Security Advisories
("Report a vulnerability" on the repository's Security tab). Do not open public issues for
security problems. We aim to acknowledge within 3 working days.

## Design notes
- **Code and certificate scanning run locally** (CLI and GitHub Action). The API does not
  accept file paths.
- **Hosted mode** (`QREADY_MODE=api`, default in Docker) blocks private, loopback,
  link-local, reserved and multicast targets after DNS resolution (SSRF guard), and
  rate-limits POST requests per client IP.
- Tokens submitted for analysis are decoded without verification and are never stored or
  logged by qready.
- `qready pqc keygen` writes private keys with mode 0600. Never commit them; `.gitignore`
  excludes `*.key.json`.
- The PQC token format is experimental and must not protect production authorisation
  decisions until interoperable standards and audited libraries are available.

## Scope of use
Only scan systems you own or are explicitly authorised to test.
