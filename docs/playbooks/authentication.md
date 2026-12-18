# Playbook: authentication (IdP, SAML, MFA, client certificates, SSH keys)

Authentication relies on **signatures**. A quantum attacker who can derive a private key
from its public key can impersonate the IdP, a user certificate or a server. That threat
starts when a cryptographically relevant quantum computer exists, so authentication is
less urgent than key exchange. But IdP migrations are slow and vendor-bound, so plan now.

## Inventory
- `qready scan oidc https://idp/realms/x`: advertised `*_signing_alg_values_supported`
  and every JWKS key (RSA size, EC curve, EdDSA, ML-DSA `AKP`).
- `qready scan saml metadata.xml`: rsa-sha1 signature methods and signing/encryption certs.
- Record MFA (OTP, push, FIDO2/passkeys), smart cards/DSC tokens, client-certificate mTLS
  and SSH user keys in the inventory under `authentication`.

## Fix now (pre-quantum)
- Remove SHA-1 SAML signatures and `none`/HS-based `id_token` algorithms (PRE-02).
- RSA signing keys at 2048 bits or more; 3072 for new keys (PRE-03).
- Rotate IdP signing keys at least yearly and automate JWKS rollover.

## Prepare (post-quantum, PQ-05)
- Ask each IdP vendor (Keycloak, Okta, Microsoft Entra, Ping, ForgeRock, WSO2, Indian
  vendors) for ML-DSA support dates in JOSE (`ML-DSA-65`) and SAML (XMLDSig).
- Plan **dual-signing**: publish classical and ML-DSA keys in JWKS; relying parties accept
  either during transition, then classical is removed.
- FIDO2/passkeys: authenticators sign with ECDSA/EdDSA today. Track FIDO Alliance PQ work;
  short credential lifetimes reduce exposure.
- Client certificates and DSC tokens: see the [PKI & HSM playbook](pki-hsm.md).
