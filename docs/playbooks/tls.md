# Playbook: transport (TLS, SSH, VPN)

**Why first:** key exchange is the only place where *today's* traffic is at risk from a
*future* quantum computer. Recorded sessions can be decrypted later (harvest now, decrypt
later). Signatures only matter once a quantum computer exists.

## 1. Fix what is broken today (PRE-01, PRE-02)
- Disable SSL 3.0, TLS 1.0, TLS 1.1 on every listener, including partner, internal and
  load-balancer health ports (`qready scan tls host --legacy`).
- Remove RC4, 3DES, export, NULL and MD5 suites.
- Enable TLS 1.3. Hybrid post-quantum key exchange exists only in TLS 1.3.

## 2. Turn on hybrid ML-KEM at the edge (PQ-01)
| Where | How |
|---|---|
| CDN / WAF | Cloudflare (default on), Akamai, AWS CloudFront, Fastly: enable PQ key agreement to the client **and** to the origin |
| AWS ALB/NLB | Use a TLS policy with ML-KEM (`ELBSecurityPolicy-TLS13-1-2-PQ-*`) |
| nginx / Apache / HAProxy | Build against OpenSSL 3.5+; `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` |
| Go services | Go 1.24+ negotiates `X25519MLKEM768` by default |
| Java | Use BouncyCastle JSSE or a PQ-capable terminating proxy until JDK TLS supports it |
| F5 / Citrix / Indian WAF vendors | Ask for the firmware version with ML-KEM; record in the inventory |

Verify: `qready scan tls host` → `TLS-PQ-KEX` (hybrid, info).

Watch for middleboxes: the ClientHello grows by about 1.1 KB, and some old IPS/DLP devices
drop it. Test through the real network path before turning it on everywhere.

## 3. SSH and SFTP (PQ-03)
OpenSSH 9.0+ offers `sntrup761x25519-sha512`; 9.9+ offers `mlkem768x25519-sha256` (default
in 10.0). Upgrade bastions and SFTP servers used for bank, NPCI, RTA and depository file
exchange. Verify with `qready scan ssh host`.

## 4. Internal, partner and VPN links (PQ-02)
- IPsec: IKEv2 with additional key exchanges (RFC 9370) using ML-KEM; check vendor support.
- Service mesh (Istio/Linkerd/Envoy): upgrade to builds with BoringSSL/AWS-LC hybrid groups.
- Databases, MQ, Kafka, core-banking links: list them in the inventory with the data shelf
  life; long-lived data goes first.
