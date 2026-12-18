# PLAN: `qready`

## Phase 0: research (done)
Indian regulatory signals (CERT-In Dec 2026 advisory, DST roadmap, RBI Q-SAFE, IRDAI 2026,
SEBI CSCRF), NIST FIPS 203/204/205, IR 8547, CNSA 2.0. Live evidence: some large Indian
bank edges already negotiate X25519MLKEM768, others don't.

## Phase 1: implement (done, v0.1.0)
- Scanners: TLS (hybrid ML-KEM via OpenSSL 3.5), SSH KEXINIT, JWT/JWE, OIDC + JWKS, SAML,
  certificates, code/config, dependencies, Indian third-party integrations.
- Inventory with Mosca urgency; rulebook with 11 sectors; pre/post/governance scores;
  DST-phased roadmap; CycloneDX 1.6 CBOM; HTML/Markdown/JSON reports.
- PQC toolkit: self-test, experimental ML-DSA-65(+Ed25519) tokens, size planning.
- CLI, FastAPI + web app, tests (pytest), ruff.

## Phase 2: deploy (in progress)
- Public GitHub repo, CI, GitHub Action, Pages site, release binaries (Linux/macOS/Windows),
  GHCR image, local Docker on port 8104 behind the workspace Caddy.
- Next: public hosted instance (Fly.io/Render/Vercel with Python), domain at launch.

## Phase 3: test
- Design partners: 2 banks (one PSU, one private), 1 insurer, 1 broker, 1 payments company.
- Validate the rulebook with their CISOs/auditors; tune severities; false-positive review on
  real repos.

## Phase 4: market
- Free OSS scanner + public "quantum readiness index" of Indian BFSI edges (opt-out friendly).
- Paid: managed continuous scanning, internal network agent, auditor-ready evidence packs,
  vendor questionnaire automation, migration services with SIs.

## Phase 5: productionise
- Agent for internal networks (scan private ranges, IPsec/IKE probing), SBOM/CBOM merge,
  HSM vendor connectors, multi-tenant dashboard, SSO, audit logs, FIPS builds.
