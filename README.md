# qready: quantum readiness for Indian banks, insurers, brokers and every industry

**qready** finds the cryptography that quantum computers will break, tells you what is
exploitable *today*, and gives you a sector-specific migration plan, a CycloneDX 1.6
**CBOM**, and tools to start moving to **ML-KEM / ML-DSA** (NIST FIPS 203/204/205).

It covers every area where cryptography lives:

| Area | What qready checks |
|---|---|
| **Transport** | TLS versions, hybrid **X25519MLKEM768** key exchange (harvest-now-decrypt-later), SSH `mlkem768x25519` / `sntrup761`, VPN and partner links (inventory) |
| **Authentication** | OIDC providers, SAML metadata (rsa-sha1, signing certs), SSH host keys, MFA/IdP roadmap |
| **Authorisation** | JWKS signing keys (RSA size, EC, EdDSA, ML-DSA `AKP`), remote-key headers (`jku`/`x5u`) |
| **Access tokens** | JWT/JWE `alg`, `none`, HMAC shared secrets, RSA-OAEP/ECDH-ES (HNDL), expiry and lifetime, post-quantum token size (cookie/header limits) |
| **PKI** | Certificates (key, size, signature, expiry), committed private keys, code/document signing (inventory) |
| **Data at rest** | Ciphers in code, RSA-wrapped keys, backups, HSMs (inventory) |
| **Code** | Java JCA, Python, Node/WebCrypto, Go, .NET, nginx/Apache/Spring TLS config, `openssl`/`keytool`/`ssh-keygen` scripts |
| **Dependencies** | OpenSSL ≥ 3.5, BouncyCastle ≥ 1.79, Go ≥ 1.24, JDK ≥ 24, liboqs/AWS-LC, JWT libraries |
| **Third party** | UIDAI/Aadhaar, NPCI (UPI/IMPS/NACH), eSign/DSC, HSM/PKCS#11, SWIFT/SFMS/RTGS, NSDL/CDSL/NSE/BSE, CKYC/Account Aggregator |
| **Governance** | Inventory, owner, Mosca-prioritised plan, vendor roadmaps, crypto agility |

Two scores keep priorities honest: **pre-quantum hygiene** (broken crypto attackers can
use now) and **post-quantum readiness** (what a quantum computer would break), plus a
**governance** score. The roadmap is phased (foundations, high-priority systems, critical
systems, everything else) and you set the dates to match your own obligations. Sector guides
point to public references for planning; they are not legal or compliance advice.

## Install

```bash
pip install git+https://github.com/Npchanchal/qready      # Python 3.11+
# or download a single-file executable (Linux, macOS, Windows) from Releases
# or run the web app:  docker run -p 8104:8104 ghcr.io/npchanchal/qready
```

Hybrid TLS detection needs **OpenSSL 3.5+** on the machine (`brew install openssl@3`,
Debian trixie, Ubuntu 25.04+). Set `QREADY_OPENSSL=/path/to/openssl` if it is not on `PATH`.
The Docker image includes it.

## Quick start

```bash
qready scan tls netbanking.yourbank.in          # TLS, hybrid ML-KEM, legacy versions, cert
qready scan oidc https://login.yourbank.in/realms/customers
qready scan jwt "$ACCESS_TOKEN"                  # decoded locally, never verified or stored
qready scan ssh sftp.yourbank.in
qready scan code ./your-repo                    # code never leaves your machine
qready scan deps ./your-repo

qready init-inventory --sector bank             # describe core banking, HSM, NPCI, SWIFT, UIDAI…
qready assess --sector bank --org "Your Bank" \
  -t netbanking.yourbank.in -t api.yourbank.in \
  --oidc https://login.yourbank.in/realms/customers \
  --code ./mobile-backend -i qready-inventory.yaml -o report/
open report/report.html                         # also report.md, report.json, cbom.cdx.json
```

Sectors: `bank`, `coop-bank`, `nbfc`, `payments`, `insurer`, `broker`, `healthcare`,
`telecom`, `government`, `saas`, `other` (`qready sectors`, `qready controls --sector insurer`).

## Web app and API

```bash
qready serve                      # http://127.0.0.1:8104, scans anything you can reach
qready serve --public             # hosted mode: blocks private/internal targets (SSRF guard)
docker compose up -d              # same, in a container on port 8104
```

API: `GET /healthz`, `GET /api/sectors`, `GET /api/controls?sector=bank`,
`POST /api/scan/{tls,ssh,jwt,oidc,saml}`, `POST /api/assess` (`?format=html`),
`GET /api/pqc/selftest`, `GET /api/pqc/sizes`. OpenAPI docs at `/docs`.
Code and certificate scanning are CLI/Action-only by design.

## CI: GitHub Action

```yaml
- uses: Npchanchal/qready@main
  with:
    sector: bank
    hosts: "api.yourbank.in"
    fail-on: critical            # break the build on committed keys, MD5/SHA-1, TLS 1.0…
    min-post-quantum-score: ""   # ratchet this up over time
- uses: actions/upload-artifact@v4
  with: { name: qready-report, path: qready-report }
```

## Post-quantum toolkit

```bash
qready pqc selftest     # ML-KEM-768, hybrid X25519+ML-KEM-768, ML-DSA-65 round trips
qready pqc sizes        # what ML-DSA does to your JWTs (4 KB cookies, 8 KB headers)
qready pqc keygen --out keys/              # experimental ML-DSA-65(+Ed25519) signing key
qready pqc sign keys/<kid>.key.json --claims '{"sub":"cust-1"}'
qready pqc verify keys/<kid>.pub.json "$TOKEN"
```

The PQC token format follows the IETF JOSE ML-DSA draft (`alg: ML-DSA-65`, `kty: AKP`) and
adds an experimental hybrid `ML-DSA-65+Ed25519`. Use it to test gateways, header limits and
latency; do not treat it as interoperable yet.

## Docs

- Playbooks: [TLS](docs/playbooks/tls.md) · [Authentication](docs/playbooks/authentication.md) ·
  [Authorisation & access tokens](docs/playbooks/access-tokens.md) · [PKI & HSM](docs/playbooks/pki-hsm.md) ·
  [Data at rest](docs/playbooks/data-at-rest.md) · [Code signing](docs/playbooks/code-signing.md)
- Sector guides: [Banks & payments](docs/sectors/banks.md) · [Insurers](docs/sectors/insurers.md) ·
  [Brokers & market intermediaries](docs/sectors/brokers.md) · [Other industries](docs/sectors/others.md)
- [Indian regulatory references (unofficial)](docs/regulatory-map.md) · [Methodology & scoring](docs/methodology.md)

## Limits

- Network scans see what a server *offers*; internal links, HSMs and partner rails need the
  inventory file.
- qready is independent and **not affiliated with or endorsed by any regulator** or other
  organisation it mentions. Regulatory references are unofficial planning summaries, **not
  legal, regulatory or compliance advice**, and may be incomplete or out of date. A qready
  report is not a certification or audit. Confirm obligations against current official
  publications and with your advisers.
- Only scan systems you own or are authorised to test.

## License

Apache-2.0. Contributions welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and
[SECURITY.md](SECURITY.md).
