# Remediation playbooks

> The snippets follow the vendor documentation as of 2026-12. Before you apply a snippet, confirm the API names and the minimum versions in the current documentation.

## `legacy-tls` - Disable SSLv3 / TLS 1.0 / TLS 1.1 and enable TLS 1.3

NSA action 2. An attacker can exploit the legacy protocol versions today. These versions cannot negotiate a post-quantum key exchange. The ML-KEM hybrid groups need TLS 1.3.

**Prerequisites**
- Find the clients that still negotiate a TLS version lower than 1.2. Use the access logs or the load balancer metrics. Tell the owners of these clients.
- Confirm that the TLS library is OpenSSL 3.5 or later, Go 1.24 or later, or JDK 21 or later. A current release of BoringSSL or AWS-LC is also sufficient.

**Steps**
1. Set the minimum protocol to TLS 1.2. If each client supports TLS 1.3, permit only TLS 1.3.
2. Where TLS 1.3 is opt-in, enable it explicitly.
3. For DTLS endpoints, move to DTLS 1.3 before you add post-quantum key shares or certificates. With packet loss, DTLS 1.2 handshakes with large post-quantum flights stall much more frequently (a simulation shown at the IAB workshop, 2026).
4. Remove the CBC, RC4 and 3DES cipher suites from the TLS 1.2 lists. Keep ECDHE with AES-256-GCM.
5. Reload the service. Monitor the handshake failure metrics for 24 to 48 hours.
6. Next, apply the tls-config workstream. It adds the post-quantum hybrid groups.

**Verification**
- openssl s_client -connect HOST:443 -tls1_1 </dev/null  # must fail
- openssl s_client -connect HOST:443 -tls1_3 </dev/null 2>&1 | grep -E 'Protocol|Cipher'
- python3 scripts/pqc.py probe --targets HOST:443

**Acceptance**
- No endpoint accepts SSLv3, TLS 1.0 or TLS 1.1, and the probe evidence is attached.
- Current clients negotiate TLS 1.3 by default.

**Rollback**
- Revert the protocol directive. Record an exception for the legacy clients, with an owner and an end date.

<details><summary>nginx</summary>

```
ssl_protocols TLSv1.2 TLSv1.3;   # TLSv1.3 only for NSS/CNSA endpoints
ssl_prefer_server_ciphers on;
ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
```
</details>

<details><summary>apache</summary>

```
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
```
</details>

<details><summary>haproxy</summary>

```
global
  ssl-default-bind-options ssl-min-ver TLSv1.2
  ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384
```
</details>

<details><summary>aws</summary>

```
# Terraform: pick a TLS 1.3 policy that includes ML-KEM (names contain 'PQ')
# aws elbv2 describe-ssl-policies --query "SslPolicies[?contains(Name,'PQ')].Name"
resource "aws_lb_listener" "https" {
  ssl_policy = "<TLS13 PQ policy from the query>"
}
```
</details>

<details><summary>python</summary>

```
ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2   # TLSv1_3 for NSS

```
</details>

<details><summary>go</summary>

```
cfg := &tls.Config{MinVersion: tls.VersionTLS12} // tls.VersionTLS13 for NSS
```
</details>

<details><summary>java</summary>

```
SSLParameters p = sslContext.getDefaultSSLParameters();
p.setProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
```
</details>

<details><summary>javascript</summary>

```
tls.createServer({ minVersion: 'TLSv1.2', ...opts })  // 'TLSv1.3' for NSS
```
</details>

<details><summary>csharp</summary>

```
SslServerAuthenticationOptions o = new() {
  EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 };
```
</details>

References: NIST SP 800-52r2; NSA PP-26-4956 action 2

## `tls-config` - Enable hybrid ML-KEM key exchange on TLS 1.3 endpoints

NSA action 2. An attacker can record TLS traffic today and decrypt it later with a quantum computer (harvest-now-decrypt-later). TLS key exchange is the main exposure of this type. NSA PP-26-4956 also names the curves that classical key exchange uses (X25519, P-256). It asks for TLS 1.3 with post-quantum or hybrid groups as RFC 10024 defines them. The CNSA 2.0 group is SecP384r1MLKEM1024.

X25519MLKEM768 has the widest client support, so enable it now on each endpoint. Add the CNSA group for NSS, and do not wait for one group before you start the other. A hybrid of a classical group and ML-KEM protects against a flaw in one of its two halves. It does not protect against a quantum attack on lattices, because a quantum computer also breaks the classical half. Because TLS negotiates groups by name, you can add a cross-family group (ML-KEM with HQC) by configuration after one becomes a standard.

**Prerequisites**
- Use a TLS stack that has ML-KEM groups. OpenSSL 3.5 or later, Go 1.24 or later and a current BoringSSL or AWS-LC have them. So does rustls with aws-lc-rs. SecP384r1MLKEM1024 needs Go 1.26 or later. On Java, hybrid TLS groups need JDK 27 or later (JEP 527).
- Enable TLS 1.3 (see legacy-tls).
- Test the load balancers and the middleboxes with the larger ClientHello (key shares of approximately 1.2 to 1.6 KB).

**Steps**
1. Upgrade the TLS library or the base image to a version that supports post-quantum algorithms (runtime-upgrade).
2. Offer X25519MLKEM768 now on each endpoint that supports it. It is the most widely deployed hybrid group.
3. Set the group preference in this order: SecP384r1MLKEM1024 (CNSA), then X25519MLKEM768 (interoperability with browsers), then secp384r1. The group secp384r1 is the classical fallback for clients without ML-KEM. No classical group resists a quantum computer. But secp384r1 is the classical group that NSA PP-26-4956 does not name. It is also the CNSA 1.0 group for NSS. Thus, where the clients permit it, remove the X25519 and P-256 fallbacks.
4. On NSS-only endpoints, when all clients support SecP384r1MLKEM1024, permit only TLS 1.3 with that group.
5. Deploy to a canary first. Examine the handshake errors and the p99 latency. Then deploy to the fleet.
6. Run the probe again. Record the negotiated group as evidence.

**Verification**
- openssl s_client -connect HOST:443 -tls1_3 -groups SecP384r1MLKEM1024 </dev/null 2>&1 | grep -E 'Negotiated TLS1.3 group|Server Temp Key'
- openssl s_client -connect HOST:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -E 'Negotiated TLS1.3 group|Server Temp Key'
- python3 scripts/pqc.py probe --targets HOST:443   # records negotiated groups per endpoint

**Acceptance**
- The probe shows that the endpoint negotiates SecP384r1MLKEM1024 (CNSA) or X25519MLKEM768 (NIST profile).
- After 7 days in production, the number of handshake failures shows no increase.
- The classical-only fallback is documented and has an end date.

**Rollback**
- Restore the previous groups line. The post-quantum groups are additive, so the fallback is safe.

<details><summary>nginx</summary>

```
ssl_protocols TLSv1.3;
ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:secp384r1;   # needs nginx linked to OpenSSL >= 3.5
```
</details>

<details><summary>apache</summary>

```
SSLProtocol -all +TLSv1.3
SSLOpenSSLConfCmd Groups SecP384r1MLKEM1024:X25519MLKEM768:secp384r1
```
</details>

<details><summary>haproxy</summary>

```
# hybrid groups need an HAProxy build with ML-KEM support (e.g. AWS-LC packages) - check yours
global
  ssl-default-bind-options ssl-min-ver TLSv1.3
  ssl-default-bind-curves SecP384r1MLKEM1024:X25519MLKEM768:secp384r1
```
</details>

<details><summary>openssl</summary>

```
# openssl.cnf (system-wide default for OpenSSL-linked services)
openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
MinProtocol = TLSv1.3
Groups = SecP384r1MLKEM1024:X25519MLKEM768:secp384r1
```
</details>

<details><summary>envoy</summary>

```
common_tls_context:
  tls_params:
    tls_minimum_protocol_version: TLSv1_3
    ecdh_curves: [X25519MLKEM768, P-384]   # BoringSSL group names; check build for P-384+ML-KEM-1024
```
</details>

<details><summary>traefik</summary>

```
tls:
  options:
    default:
      minVersion: VersionTLS13
      curvePreferences: [X25519MLKEM768, CurveP384]   # Go crypto/tls names
```
</details>

<details><summary>caddy</summary>

```
tls {
  protocols tls1.3
  curves x25519mlkem768 secp384r1
}
```
</details>

<details><summary>k8s</summary>

```
# ingress-nginx ConfigMap
data:
  ssl-protocols: "TLSv1.3"
  ssl-ecdh-curve: "SecP384r1MLKEM1024:X25519MLKEM768:secp384r1"
```
</details>

<details><summary>java</summary>

```
# JDK 27+ (JEP 527): X25519MLKEM768 is default; CNSA group must be listed explicitly
-Djdk.tls.namedGroups=SecP384r1MLKEM1024,X25519MLKEM768,secp384r1
# or per connection: sslParameters.setNamedGroups(new String[]{"X25519MLKEM768","secp384r1"});
```
</details>

<details><summary>go</summary>

```
cfg := &tls.Config{
  MinVersion: tls.VersionTLS13,
  // Go 1.24 added X25519MLKEM768; Go 1.26 adds SecP256r1MLKEM768 + SecP384r1MLKEM1024 (all default-on).
  // Leaving CurvePreferences nil keeps the defaults; set it only to pin the CNSA group first.
  CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.CurveP384},
}
```
</details>

<details><summary>python</summary>

```
# Python's ssl uses the linked OpenSSL; with OpenSSL >= 3.5 configure groups in openssl.cnf
# (see 'openssl' snippet); Python 3.15+: ctx.set_groups('SecP384r1MLKEM1024:X25519MLKEM768')
```
</details>

<details><summary>javascript</summary>

```
tls.createServer({ minVersion: 'TLSv1.3',
  ecdhCurve: 'SecP384r1MLKEM1024:X25519MLKEM768:secp384r1', ...opts })  // Node built on OpenSSL >= 3.5
```
</details>

<details><summary>rust</summary>

```
// rustls + aws-lc-rs: X25519MLKEM768 is available; enable the `prefer-post-quantum` feature
// to prioritise it (check SecP384r1MLKEM1024 support in your rustls version)
let provider = rustls::crypto::aws_lc_rs::default_provider();
```
</details>

<details><summary>yaml</summary>

```
# Set the groups list in the service's TLS config to:
#   SecP384r1MLKEM1024, X25519MLKEM768, secp384r1
```
</details>

References: NSA PP-26-4956 action 2; RFC 10024 hybrid ML-KEM TLS groups (X25519MLKEM768 0x11EC, SecP256r1MLKEM768 0x11EB, SecP384r1MLKEM1024 0x11ED); OpenSSL 3.5 release notes

## `tls-code` - Make application TLS settings PQ-capable (version and groups)

NSA action 2. Hard-coded TLS versions, cipher lists or curve preferences in code override the library defaults. They can block post-quantum key exchange even after you upgrade the runtime.

**Prerequisites**
- Use a runtime that supports post-quantum algorithms (runtime-upgrade).

**Steps**
1. Remove the hard-coded legacy protocol constants (TLSv1, TLSv1_1, and SSLv23 pinned to old versions).
2. Use the library defaults and not an explicit curve list. If you must have a list, put the ML-KEM hybrids first.
3. Put the TLS configuration in one module. Then a future algorithm change is one edit (cryptographic agility).
4. Add an integration test that connects with -groups SecP384r1MLKEM1024 or X25519MLKEM768.

**Verification**
- Run a unit test or an integration test that asserts the negotiated group (for example, Go ConnectionState().CurveID).
- python3 scripts/pqc.py scan . --only code  # finding disappears

**Acceptance**
- No legacy TLS constants remain in the code.
- A CI test asserts the negotiated group.

**Rollback**
- Revert the commit. The defaults stay safe.

<details><summary>go</summary>

```
cfg := &tls.Config{MinVersion: tls.VersionTLS12} // tls.VersionTLS13 for NSS
cfg := &tls.Config{
  MinVersion: tls.VersionTLS13,
  // Go 1.24 added X25519MLKEM768; Go 1.26 adds SecP256r1MLKEM768 + SecP384r1MLKEM1024 (all default-on).
  // Leaving CurvePreferences nil keeps the defaults; set it only to pin the CNSA group first.
  CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.CurveP384},
}
```
</details>

<details><summary>java</summary>

```
SSLParameters p = sslContext.getDefaultSSLParameters();
p.setProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
# JDK 27+ (JEP 527): X25519MLKEM768 is default; CNSA group must be listed explicitly
-Djdk.tls.namedGroups=SecP384r1MLKEM1024,X25519MLKEM768,secp384r1
# or per connection: sslParameters.setNamedGroups(new String[]{"X25519MLKEM768","secp384r1"});
```
</details>

<details><summary>python</summary>

```
ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2   # TLSv1_3 for NSS

# Python's ssl uses the linked OpenSSL; with OpenSSL >= 3.5 configure groups in openssl.cnf
# (see 'openssl' snippet); Python 3.15+: ctx.set_groups('SecP384r1MLKEM1024:X25519MLKEM768')
```
</details>

<details><summary>javascript</summary>

```
tls.createServer({ minVersion: 'TLSv1.2', ...opts })  // 'TLSv1.3' for NSS
tls.createServer({ minVersion: 'TLSv1.3',
  ecdhCurve: 'SecP384r1MLKEM1024:X25519MLKEM768:secp384r1', ...opts })  // Node built on OpenSSL >= 3.5
```
</details>

<details><summary>csharp</summary>

```
SslServerAuthenticationOptions o = new() {
  EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 };
```
</details>

<details><summary>rust</summary>

```
// rustls + aws-lc-rs: X25519MLKEM768 is available; enable the `prefer-post-quantum` feature
// to prioritise it (check SecP384r1MLKEM1024 support in your rustls version)
let provider = rustls::crypto::aws_lc_rs::default_provider();
```
</details>

References: NSA PP-26-4956 action 2

## `cloud-tls-policy` - Move managed load balancers / CDNs / gateways to PQ TLS policies

NSA action 2. Managed TLS terminators negotiate the key exchange for you. Providers now publish TLS 1.3 policies with ML-KEM hybrids. The default policy is usually not one of them.

**Prerequisites**
- List the post-quantum policies of the provider (see the command below).
- Confirm that the clients support TLS 1.3.

**Steps**
1. Behind a CDN, treat the connection as two legs. From the client to the edge, hybrid ML-KEM is on by default at the major CDNs (as of 2026-12). These are Vercel, Cloudflare, Fastly, CloudFront, Akamai, Google Cloud Load Balancing and Azure Front Door. From the edge to the origin, it is usually not on. Cloudflare uses it only when the origin supports it, and the other CDNs vary. Probe the public hostname to confirm the edge. Then probe the origin directly and correct that leg.
2. List the available policies. Select the TLS 1.3 policy that includes ML-KEM.
3. Set this policy explicitly on each HTTPS or TLS listener, API gateway domain and CDN distribution (in IaC).
4. Apply the policy to staging and probe it. Then apply it to production.
5. Add a policy-as-code guard that rejects policies without post-quantum key exchange (OPA, Conftest or a custom tfsec rule).

**Verification**
- python3 scripts/pqc.py probe --targets LB_DNS:443
- aws elbv2 describe-listeners --load-balancer-arn ARN --query 'Listeners[].SslPolicy'

**Acceptance**
- Each listener that faces the internet uses a post-quantum policy, and the IaC and the probe evidence show it.
- Behind a CDN, the origin leg also negotiates ML-KEM (probe the origin directly).

**Rollback**
- Set the listener back to the previous policy. This causes no downtime.

<details><summary>aws</summary>

```
aws elbv2 describe-ssl-policies --query "SslPolicies[?contains(Name,'PQ')].Name" --output table
# NSS / CNSA 2.0: ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07 (ML-KEM-1024 + P-384)
# General: ELBSecurityPolicy-TLS13-1-2-PQ-2025-09 / -1-3-PQ-2025-09 (hybrid ML-KEM groups)
resource "aws_lb_listener" "https" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07"
}
# CloudFront: viewer policies include hybrid PQ; prefer TLSv1.3_2025. API Gateway / Transfer: PQ policy
```
</details>

<details><summary>gcp</summary>

```
resource "google_compute_ssl_policy" "pq" {
  name = "tls13-modern"
  min_tls_version = "TLS_1_2"
  profile = "MODERN"
}
# SSL policies have no PQ setting; PQ key exchange depends on the Google front end - confirm with the probe
```
</details>

<details><summary>azure</summary>

```
# Front Door: select the TLS key-exchange policy with hybrid PQ groups;
# App Service / Functions negotiate X25519MLKEM768 (platform-managed);
# Application Gateway: confirm ML-KEM support for your SKU, then probe
```
</details>

References: Provider TLS policy documentation; NSA PP-26-4956 action 2

## `db-tls` - Database TLS: TLS 1.3, PQ groups, CNSA-strength server certificates

NSA action 2. Database connections carry sensitive data with a long life. This data has a high value for an attacker who records traffic today and decrypts it later (harvest-now-decrypt-later).

**Prerequisites**
- For a self-managed database, use an engine version that links to OpenSSL 3.5 or later. For a managed database, confirm that the provider has post-quantum support.

**Steps**
1. Require TLS for all client connections.
2. Set the minimum version to TLS 1.2, or to TLS 1.3 where the clients permit it. Where the engine has a setting for groups, set post-quantum groups.
3. Rotate the CA of the managed database to an RSA-4096 or ECC-384 CA bundle now. Plan a move to ML-DSA when the provider offers it.
4. Update the client trust bundles before you rotate the CA.

**Verification**
- openssl s_client -starttls postgres -connect DB:5432 -groups X25519MLKEM768 </dev/null

**Acceptance**
- All database connections use TLS 1.2 or later. Where the engine supports it, the connection negotiates a post-quantum group.

**Rollback**
- Revert the parameter group or the configuration. Keep the old CA bundle in the trust store during the rotation.

<details><summary>aws</summary>

```
resource "aws_db_instance" "db" {
  ca_cert_identifier = "rds-ca-ecc384-g1"
}
```
</details>

<details><summary>postgres</summary>

```
ssl = on
ssl_min_protocol_version = 'TLSv1.3'
ssl_groups = 'SecP384r1MLKEM1024:X25519MLKEM768:secp384r1'   # PostgreSQL 18+ (ssl_ecdh_curve before)
```
</details>

<details><summary>mysql</summary>

```
[mysqld]
require_secure_transport = ON
tls_version = TLSv1.3
```
</details>

References: Provider DB TLS docs

## `ssh-kex` - SSH: post-quantum key exchange first, remove SHA-1 / small-DH KEX

NSA action 2. An attacker can record SSH sessions today and decrypt them later, unless the key exchange is post-quantum. OpenSSH 9.9 or later offers mlkem768x25519-sha256. It is the default from version 10.0. Version 10.1 gives a warning when the key exchange is not post-quantum.

**Prerequisites**
- Use OpenSSH 9.9 or later on the servers and the clients, or a vendor SSH with ML-KEM key exchange.
- Make an inventory of the automation clients (CI, Ansible, SFTP partners) and their SSH versions.

**Steps**
1. Upgrade OpenSSH (or the vendor SSH) on the bastions and the servers.
2. Set KexAlgorithms with the post-quantum algorithms first. Keep curve25519-sha256 only as a fallback for the transition.
3. For NSS and CNSA, upstream OpenSSH does not have mlkem1024nistp384-sha384 (RFC 10042). RHEL and AlmaLinux carry it as a downstream patch. Use an SSH implementation that offers it, or record mlkem768x25519-sha256 as an interim POA&M item.
4. Enable logging of key exchanges that are not post-quantum (OpenSSH 10.6 sshd WarnWeakCrypto, on by default). Use this log to find the clients that still need an upgrade.
5. Remove diffie-hellman-group1-sha1, group14-sha1 and group-exchange-sha1.
6. Reload sshd. Keep an existing session open while you test.

**Verification**
- ssh -Q kex | grep -Ei 'mlkem|sntrup'
- ssh -vv HOST exit 2>&1 | grep 'kex: algorithm'
- python3 scripts/pqc.py probe --ssh HOST:22

**Acceptance**
- With current clients, all servers negotiate an ML-KEM (or sntrup761) hybrid key exchange.
- No server offers a SHA-1 or group1 key exchange.

**Rollback**
- Remove the drop-in file. Reload sshd.

<details><summary>ssh</summary>

```
# /etc/ssh/sshd_config.d/50-pq.conf
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
# CNSA 2.0 (implementations that support RFC 10042): KexAlgorithms mlkem1024nistp384-sha384
```
</details>

References: OpenSSH 9.9 / 10.0 / 10.1 / 10.6 release notes; https://www.openssh.org/pq.html; RFC 10042; RFC 9941 (sntrup761x25519-sha512)

## `ipsec-ike` - IPsec/IKEv2: add ML-KEM as an additional key exchange (RFC 9370; ML-KEM-1024 for CNSA 2.0)

NSA action 2. VPN tunnels carry bulk traffic. They are a primary target for an attacker who records traffic today and decrypts it later (harvest-now-decrypt-later). NSA lists IPsec explicitly.

**Prerequisites**
- Use strongSwan 6.0 or later, or vendor firmware with RFC 9370 and ML-KEM.
- Confirm that the peer also supports them.

**Steps**
1. Upgrade the IKE daemon or the appliance firmware.
2. Add ke1_mlkem1024 (strongSwan) to the IKE and ESP proposals. Keep ecp384 as the initial key exchange. IKE fragmentation does not apply to IKE_SA_INIT. Thus the ML-KEM exchange runs in IKE_INTERMEDIATE (RFC 9242), where fragmentation applies. Keep IKE fragmentation on at the two peers (RFC 7383, strongSwan fragmentation = yes, the default). Expect a slower setup on lossy links, where larger messages span more packets.
3. Use aes256gcm16 with prfsha384 (CNSA).
4. Rekey the tunnel. Then confirm the additional key exchange in the SA list.

**Verification**
- swanctl --list-sas | grep -i mlkem

**Acceptance**
- All tunnels show an additional key exchange with ML-KEM.

**Rollback**
- Remove the ke1_ suffix. Reload the configuration.

<details><summary>strongswan</summary>

```
connections { site-a { proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024
  children { net { esp_proposals = aes256gcm16-ecp384-ke1_mlkem1024 } } } }
```
</details>

<details><summary>libreswan</summary>

```
# Libreswan: check your release for ML-KEM additional key exchange support;
ike=aes_gcm256-sha2_384;dh20
```
</details>

References: RFC 9370; RFC 9242; RFC 7383; RFC 9958 section 12; NSA PP-26-4956

## `pki-ca` - Stand up a post-quantum CA hierarchy (ML-DSA roots of trust; ML-DSA-87 for CNSA 2.0)

NSA action 3. Each certificate migration depends on a post-quantum root and a post-quantum issuing CA. Roots take the longest time to distribute into trust stores and devices. Verifiers must move first, because an attacker chooses which certificate to present. Thus a relying party that still trusts the classical root stays exposed, and the number of migrated services does not change this. The migration of a trust path is complete only when its relying parties no longer trust the classical root.

**Prerequisites**
- Use HSM firmware that supports ML-DSA-87 key generation and signing (confirm with the vendor).
- Update the CP and the CPS so that they include ML-DSA.
- Make an inventory of the relying parties and their support for post-quantum certificates.
- List the relying parties that you cannot update (devices, partners, old clients). Record how long each one keeps its trust anchors. These relying parties decide how long the classical root stays trusted.

**Steps**
1. Design a separate ML-DSA-87 root and issuing CA, parallel to the classical hierarchy. Decide if mixed relying parties need composite certificates or dual certificates. A composite protects against a flaw in one of the two algorithms, but it does not complete the migration. Use explicitly defined composite pairs (draft-ietf-lamps-pq-composite-sigs) with new component keys. Never use an existing classical key as a component. Two related certificates (RFC 9763) work only where relying parties enforce the use of the two together (RFC 9958 section 13.3).
2. Hold the key ceremony. Generate the root key in the HSM. Sign the root certificate. Publish the CRL and OCSP.
3. Issue the subordinate CA. Update the profiles of ACME, cert-manager and the internal CA tooling.
4. Distribute the new root to the trust stores as an independent root (OS images, JVM cacerts, containers, devices). A cross-certificate from the classical root only links the two hierarchies. A chain through it still depends on the classical algorithm.
5. For devices that keep one trust anchor for decades, provision the post-quantum anchor before they ship (ML-DSA, or LMS or XMSS for firmware). Compare their memory limits and handshake limits with the ML-DSA sizes.
6. Outside NSS, a long-lived root that signs rarely can use SLH-DSA (FIPS 205) where relying parties verify it. Its security depends only on hash functions and not on lattices. Its large signatures (7,856 bytes or more) have little effect at a root. CNSA 2.0 roots stay ML-DSA-87.
7. Pilot ML-DSA leaf certificates on internal services whose clients support post-quantum algorithms.
8. Keep the classical CA until all relying parties validate ML-DSA. Then remove the classical root from their trust stores. Set a date for each relying party.
9. If you create or re-key a classical root or issuing CA during this time, use RSA-3072 or larger, or P-384. This is the base size for roots in NSA PP-26-4956. Use RSA-2048 only where legacy relying parties require it. These sizes meet the advisory, but they do not make the root quantum-resistant.

**Verification**
- openssl x509 -in root.crt -noout -text | grep -E 'ML-DSA-87|Public Key Algorithm'
- openssl verify -CAfile root.crt -untrusted issuing.crt leaf.crt

**Acceptance**
- The post-quantum root and the issuing CA operate in the HSM.
- All managed trust stores contain the new root.
- At least one production service uses an ML-DSA leaf certificate.
- The work is complete when relying parties no longer trust the classical root, or each exception has an owner and an end date.

**Rollback**
- The classical hierarchy stays authoritative until the cutover. The post-quantum chain is additive.

<details><summary>openssl</summary>

```
openssl genpkey -algorithm ML-DSA-87 -out root.key      # use the HSM provider in production
openssl req -x509 -new -key root.key -days 7300 -subj '/CN=Example PQ Root CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -out root.crt
openssl x509 -in root.crt -noout -text | grep -A1 'Signature Algorithm'
```
</details>

<details><summary>aws</summary>

```
# AWS Private CA supports ML-DSA: KeyAlgorithm and SigningAlgorithm = ML_DSA_87 in ca.json
aws acm-pca create-certificate-authority --certificate-authority-configuration file://ca.json --certificate-authority-type ROOT
```
</details>

References: NSA PP-26-4956 action 3; RFC 9881 (ML-DSA in X.509); FIPS 204; RFC 9958 section 13; IAB post-quantum authentication workshop, Prague 2026-10 (IETF blog, 2026-11-12)

## `cert-reissue` - Certificates: automate issuance and short lifetimes; ML-DSA where relying parties accept it

NSA action 4. A quantum computer can break certificate keys of each classical size. NIST IR 8547 (final, 2026-10-27) deprecates RSA, ECDSA and EdDSA after 2030 and disallows them after 2035. Thus a larger classical key is not a post-quantum step. Automation changes the result. With automated issuance and short lifetimes, a move to ML-DSA is a renewal and not a project.

No publicly trusted CA issues ML-DSA TLS certificates yet. CA/B Forum ballot SC-106 is a draft, and Chrome works toward Merkle Tree Certificates from 2027. Thus public certificates need agility now. A private PKI can move to ML-DSA where relying parties validate it.

**Prerequisites**
- Make a certificate inventory with the owners and the expiry dates. Use the certificate findings of this report.
- Set up automated issuance for each service (ACME, cert-manager or a CA API).

**Steps**
1. Automate issuance and renewal for each listed certificate. Update the ACME clients and the TLS stacks. Then a re-issue across the fleet is a routine job and not a project.
2. Shorten the lifetimes to 90 days or less. Then an algorithm change deploys with the normal renewal.
3. For the public WebPKI, do not start a re-issue campaign only to change the classical key type or size. Such a change adds no quantum resistance. Continue the automation work. Track CA support and browser support for post-quantum certificates.
4. For a private PKI and internal mTLS, issue ML-DSA leaf certificates from the post-quantum CA (pki-ca) where clients validate them. OpenSSL 3.5 or later validates them. Chrome 150 or later accepts ML-DSA trust anchors in a private PKI.
5. For NSS (CNSA 2.0 profile), the CNSA 1.0 sizes are the NSS interim rule until ML-DSA-87 certificates are accepted. These sizes are P-384, RSA-3072 or larger, and SHA-384. Move the P-256 and Ed25519 certificates first, because NSA PP-26-4956 names them.
6. Before you move a service to ML-DSA certificates, measure the handshake. Each ML-DSA-65 certificate adds approximately 5 KB (1,952-byte key, 3,309-byte signature). Test the middleboxes, the embedded clients and DTLS (see legacy-tls).
7. Remove expired certificates and unused certificates from the repository.

**Verification**
- openssl x509 -in cert.pem -noout -text | grep -E 'Public Key Algorithm|NIST CURVE|Signature Algorithm|Not After'
- python3 scripts/pqc.py scan . --only material

**Acceptance**
- Each listed certificate renews automatically and has a lifetime of 90 days or less.
- The CA issues ML-DSA leaf certificates where relying parties validate them.
- For NSS, no certificate below the CNSA 1.0 sizes (P-384 or RSA-3072) remains.

**Rollback**
- Keep the previous certificate and key until you validate the new one. The renewal automation issues the certificate again.

<details><summary>k8s</summary>

```
apiVersion: cert-manager.io/v1
kind: Certificate
spec:
  duration: 2160h      # 90 days
  renewBefore: 720h
  privateKey:
    rotationPolicy: Always
    # algorithm: ECDSA, size: 384 for NSS (CNSA 1.0); switch to the PQ issuer once clients validate ML-DSA
```
</details>

<details><summary>aws</summary>

```
# ACM public certificates renew automatically; for NSS use the CNSA 1.0 curve
resource "aws_acm_certificate" "c" {
  key_algorithm = "EC_secp384r1"
}
```
</details>

<details><summary>openssl</summary>

```
# private PKI with ML-DSA-capable clients
openssl req -new -newkey ML-DSA-87 -nodes -keyout svc.key -out svc.csr
# NSS interim (CNSA 1.0)
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -keyout svc.key -out svc.csr
```
</details>

References: NSA PP-26-4956 action 4; NIST IR 8547 (final, 2026-10-27); CNSA 1.0 parameters (NSS only)

## `keystore-inventory` - Inventory opaque keystores (PKCS#12, JKS, PKCS#7)

NSA action 1. Keystores hide their algorithms behind passwords. You must open them to know what to migrate.

**Prerequisites**
- Get access to the keystore passwords through the secrets manager. Never paste a password into a ticket.

**Steps**
1. List the entries and the algorithms with the commands below.
2. Record the alias, the key algorithm and size, the signature algorithm, the expiry and the owner in the CBOM.
3. If the keystore holds private keys and is in git, follow private-key-in-repo.
4. Annotate the finding with the result (pqc.py annotate).

**Verification**
- Confirm that the finding has an annotation with the algorithm details. If a quantum computer can break the algorithm, confirm that a follow-up issue exists.

**Acceptance**
- Each keystore has a recorded algorithm and a recorded owner.

**Rollback**
- A rollback is not applicable, because the work is read-only.

<details><summary>java</summary>

```
keytool -list -v -keystore store.jks | grep -E 'Alias|Signature algorithm|Subject Public Key|Valid'
```
</details>

<details><summary>openssl</summary>

```
openssl pkcs12 -in store.p12 -nokeys -info | openssl x509 -noout -text | grep -E 'Public Key Algorithm|Signature Algorithm'
openssl pkcs7 -in bundle.p7b -print_certs -noout
```
</details>

References: NSA PP-26-4956 action 1

## `private-key-in-repo` - Remove private keys from source control, rotate, and purge history

NSA action 4. Each person with access to the repository, or to a leaked clone, holds the key. The key is compromised today, and the algorithm does not change that. The rotation is also the time to move to keys of CNSA strength.

**Prerequisites**
- Find where each key is in use. The finding evidence gives the certificate CN or the SSH fingerprint.

**Steps**
1. Generate a replacement key in a KMS, an HSM or a secrets manager (P-384 now, ML-DSA-87 where supported).
2. Issue the certificate again or rotate the SSH key. Then deploy it.
3. Revoke the old certificate, or remove the old public key from authorized_keys.
4. Delete the file. Purge it from the git history (coordinate a force-push).
5. Add secret scanning (pre-commit and CI) so that no key comes back into the repository.
6. For test fixtures, generate the keys at test time and do not commit them.

**Verification**
- git log --all -- path/to/key.pem  # empty after purge
- python3 scripts/pqc.py scan . --only material

**Acceptance**
- No private key is in the repository or in its history.
- The old credentials are revoked.
- CI enforces secret scanning.

**Rollback**
- A rollback is not applicable. Treat the exposed key as compromised.

<details><summary>git</summary>

```
git filter-repo --invert-paths --path path/to/key.pem   # coordinate: rewrites history
# pre-commit: gitleaks protect --staged / trufflehog git file://. --since-commit HEAD
```
</details>

References: NSA PP-26-4956 action 4

## `committed-ciphertext` - Committed secrets and ciphertext: rotate, then re-encrypt to post-quantum or symmetric recipients

NSA action 5. Ciphertext in git is harvested by design. Each clone, each fork and each CI cache keeps it, with its history. An attacker who breaks a classical public key can open all data wrapped to that key. This applies to X25519 or PGP recipients in sops and age, Sealed Secrets RSA-OAEP, the GPG key files of git-crypt, and PGP or age messages. A new encryption does not remove the old copies, so you must change the secrets themselves.

**Prerequisites**
- List each secret in each file (names only) and its owner.
- Use sops 3.12.0 or later and age 1.3.0 or later for post-quantum age recipients, or use a cloud KMS key.

**Steps**
1. Rotate the underlying secrets (new passwords, tokens, keys). The old ciphertext stays in the history.
2. For sops, set .sops.yaml to symmetric KMS keys (AWS or GCP KMS, Vault transit) or to post-quantum age recipients (age1pq1...). Remove the X25519, PGP and RSA recipients. Then run sops updatekeys on each file. One classical recipient is sufficient to expose the data key.
3. Sealed Secrets has no post-quantum mode (RSA-OAEP). Move these secrets to a KMS-backed secrets manager that syncs into the cluster. As an alternative, record a POA&M with restricted repository access.
4. git-crypt wraps its repository key with GPG and cannot rotate it in place. Migrate the files to sops with KMS or post-quantum age recipients. Then rotate the secrets.
5. For age files and PGP files, encrypt them again to age -pq identities (age-keygen -pq, age 1.3.0 or later), or delete them.
6. Until the rotation is complete, restrict who can read the repository, its forks and its CI caches.
7. Add a CI check that fails when a commit adds a classical recipient (run pqc-audit again with --fail-on).

**Verification**
- python3 scripts/pqc.py scan .   # no SECRETS-* / CIPHERTEXT-* findings with classical recipients
- grep -rn 'age1' .sops.yaml   # only age1pq1... recipients remain
- sops --version   # >= 3.12.0 for post-quantum age recipients

**Acceptance**
- Each secret that was ever committed under a classical recipient is rotated.
- No classical public-key recipient remains in .sops.yaml or in the encrypted files.

**Rollback**
- Keep the old private keys offline until you confirm that each re-encrypted file decrypts.

<details><summary>sops</summary>

```
# .sops.yaml - symmetric KMS (AES-256) or post-quantum age recipients only
creation_rules:
  - path_regex: secrets/.*\.yaml$
    kms: arn:aws:kms:us-east-1:111122223333:key/EXAMPLE
    # age: age1pq1...   (sops >= 3.12.0, age >= 1.3.0)
# then, per file:  sops updatekeys -y secrets/app.yaml
```
</details>

<details><summary>age</summary>

```
age-keygen -pq -o key.txt            # ML-KEM-768 + X25519 hybrid identity (age >= 1.3.0)
age -R recipients.txt -o file.age file   # recipients.txt holds age1pq1... lines
```
</details>

<details><summary>k8s</summary>

```
# Replace SealedSecret objects with secrets synced from a KMS-backed secrets manager,
# then rotate every value that was ever sealed in git.
```
</details>

<details><summary>git</summary>

```
# git-crypt: export the plaintext files, delete .git-crypt/ and .gitattributes filters,
# re-encrypt with sops (KMS / age PQ), rotate the secrets, then purge history if required
```
</details>

References: age v1.3.0 release notes; sops 3.12.0 changelog; Sealed Secrets docs/developer/crypto.md; RFC 9980

## `release-signing` - Release, artifact and OpenPGP keys: hardware custody now, ML-DSA / LMS signatures next

NSA action 4. Signing keys authenticate everything that you ship. NSA PP-26-4956 moves authentication from 'later' to 'now'. It names Ed25519 and P-256, which are the defaults of minisign, signify, cosign and modern GnuPG. A stolen signing key is the larger risk in daily operation, so custody is the first step.

**Prerequisites**
- Record the owner and the storage location of each signing identity. Include PGP release keys, minisign and signify keys, cosign keys, SSH commit-signing keys and code-signing certificates.

**Steps**
1. Move the private signing keys into hardware (an HSM, a cloud KMS or a hardware security key). Keep none in the repository or in plaintext CI variables.
2. For long-lived artifacts (firmware, installers, OS images), use LMS, XMSS or ML-DSA-87 signatures (see firmware-signing). During the transition, also sign with the classical key. Hash-based signatures (LMS or XMSS, or SLH-DSA outside NSS) make the longest-lived artifacts independent of lattices.
3. For OpenPGP, create RFC 9980 keys where verifiers support them (GnuPG 2.5.24 or later with --allow-9980). Use ML-DSA-87+Ed448 for signing and ML-KEM-1024+X448 for encryption. Publish these keys next to the classical key. Sign releases with both keys.
4. Sigstore and cosign have no generally available ML-DSA signing as of 2026-11. Keep the keys in a KMS (cosign generate-key-pair --kms ...), or use keyless signing with transparency-log monitoring. Track the post-quantum work of the project.
5. minisign and signify support only Ed25519. Plan a second, post-quantum signature for the same artifacts.
6. Publish key fingerprints and rotations through a second channel. Verify rotation requests out of band. Attackers will use post-quantum urgency as a pretext for phishing.

**Verification**
- python3 scripts/pqc.py scan .   # PGP-KEY / SIGN-* findings show the algorithms in use
- gpg --verify release.tar.gz.asc release.tar.gz

**Acceptance**
- Each signing key has an owner and is in hardware custody.
- Long-lived artifacts carry a post-quantum signature (ML-DSA or LMS).
- No private signing key is in the repository.

**Rollback**
- Classical signatures continue while you sign with both keys. Verifiers fall back to them.

<details><summary>openpgp</summary>

```
gpg --show-keys --with-colons KEYS.asc | awk -F: '/^pub|^sub/{print $1, $4, $5}'   # field 4 = algorithm id (1 RSA, 22/27 EdDSA, 30/31 ML-DSA, 35/36 ML-KEM)
```
</details>

<details><summary>cosign</summary>

```
cosign generate-key-pair --kms awskms:///alias/release-signing   # key stays in KMS
```
</details>

<details><summary>minisign</summary>

```
# minisign / signify: Ed25519 only - keep the secret key offline / in hardware and add a
# second PQ signature (e.g. OpenPGP RFC 9980 ML-DSA) for long-lived artifacts
```
</details>

References: NSA PP-26-4956 action 4; RFC 9980; GnuPG 2.5.24 announcement; OpenSSH 10.6 release notes; CNSA 2.0 (LMS/XMSS for firmware)

## `firmware-signing` - Re-sign software and firmware with LMS/XMSS or ML-DSA (ML-DSA-87 for CNSA 2.0)

NSA action 4. Signed firmware and boot chains stay in use for many years. CNSA 2.0 requires LMS or XMSS (SP 800-208) for firmware signing. It requires ML-DSA-87 for general code signing.

**Prerequisites**
- Confirm with the vendor that the device boot ROM or the bootloader can verify LMS or XMSS.
- Use an HSM that supports stateful hash-based signatures and state management.

**Steps**
1. Select LMS (or XMSS) single-tree parameters with SHA-256/192 or SHAKE, as SP 800-208 and CNSA 2.0 specify.
2. Generate the keys in the HSM. Enforce the state backup rules. Never use a one-time key more than one time.
3. Run stateful signing on one signer for each key. Do not use load-balanced signers or replicated signers. Never restore the key state from a backup, a VM snapshot or an HSM clone. A reused state permits forgery. A key that must outlive its HSM needs a planned state handover. Short-lived keys do not need a handover. Each key signs a batch of images, and then you retire it (RFC 9958 section 8.2).
4. Size the tree for the number of signatures in the lifetime of the key. A tree of height H signs 2^H times. Signatures grow with H. For LMS with 32-byte hashes and W=8, a signature is 1,452 bytes at H=10 and 1,772 bytes at H=20.
5. During the transition, where bootloaders verify both signatures, sign with the classical key and with LMS.
6. Update the secure-boot root key or the key manifest in the next firmware release.
7. Write a runbook for release engineering. Include the signing ceremony, the state accounting and the monitoring of remaining signatures.

**Verification**
- Confirm that the bootloader verifies the LMS-signed image on test hardware.
- Reconcile the signature counter and the state records after each signing operation.

**Acceptance**
- All new firmware releases have an LMS or XMSS signature.
- Fielded devices have the updated root of trust.

**Rollback**
- Keep the classical signature while you sign with both keys.

References: NIST SP 800-208; CNSA 2.0; NSA PP-26-4956 action 4; RFC 8554 (LMS); RFC 9958 sections 8.2 and 10.3

## `kex-code` - Replace classical key establishment in code with ML-KEM (ML-KEM-1024 for CNSA 2.0)

NSA action 5. RSA key transport and (EC)DH key exchange in application code are exposed to harvest-now-decrypt-later. An attacker records the data today and decrypts it later with a quantum computer. Prefer a standard protocol (TLS 1.3 with post-quantum groups, HPKE with ML-KEM) to a custom use of a KEM.

**Prerequisites**
- Identify the type of protocol. For transport like TLS, use TLS. For message encryption, use HPKE or CMS KEMRecipientInfo. For key wrapping, use a KMS.
- Use a library that supports post-quantum algorithms (see the versions below).
- The wire format has a version or an algorithm identifier.

**Steps**
1. First examine how the code uses keys. A KEM is not a direct replacement for Diffie-Hellman. One KEM exchange is authenticated, which needs a round trip, or it is non-interactive. It is never both (RFC 9958 section 9.1). Some code combines two static keys without a round trip. Examples are crypto_box (NaCl, libsodium), Noise patterns with static-static DH, X3DH, HPKE Auth modes and the static-DH methods of EDHOC. Such code needs one of three protocol changes. The first is a round trip in which each side encapsulates to the key of the other side. The second is an ephemeral KEM exchange that you sign with ML-DSA. The third is a KEM next to the static DH, as in PQXDH and the hfs patterns of Noise. The third change gives post-quantum confidentiality, but authentication stays classical. HPKE with ML-KEM has no Auth mode. Use Base mode. Sign the message.
2. Add an algorithm identifier to the message format or the key format (cryptographic agility).
3. Compare the sizes with each limit on the path (stored-key columns, length fields, packets, device memory). An ML-KEM-768 encapsulation key is 1,184 bytes and a ciphertext is 1,088 bytes. An ML-KEM-1024 encapsulation key is 1,568 bytes and a ciphertext is 1,568 bytes. An X25519 public key is 32 bytes. Widen the database columns first (pq-storage).
4. Generate ML-KEM-1024 key pairs. Publish the encapsulation keys in the places where you published the RSA or EC public keys.
5. On the sender, encapsulate. Then derive the AES-256-GCM key with HKDF-SHA-384 over the shared secret and all the data that the exchange must bind. That data is the ciphertext, the public key of the recipient and the protocol context (session ID or transcript). A KEM alone gives no sender authentication, no replay protection and no freshness. Several ciphertexts can carry the same secret, so never use a ciphertext as an identifier (RFC 9958 sections 9.2.2 and 15.5).
6. On the receiver, decapsulate. Reject unknown algorithm identifiers. ML-KEM does not report a bad ciphertext, because implicit rejection returns an unrelated secret. Thus a failure shows when the derived key fails to authenticate. Treat that failure as a transport error. Start a new encapsulation.
7. A hybrid is optional. For a hybrid, combine ECDH P-384 and ML-KEM-1024 with a standard combiner. Standard combiners are the TLS 1.3 hybrid groups, X-Wing, draft-irtf-cfrg-hybrid-kems and RFC 9370 for IKEv2. Never use XOR or an ad hoc concatenation. A hybrid protects against a flaw in one of its two halves, but not against a quantum attack on lattices. The algorithm identifier lets you add a second post-quantum KEM later (HQC, after it becomes a standard).
8. Migrate the stored data that is encrypted under keys wrapped with RSA or ECDH (wrap the keys again).
9. After all peers are upgraded, remove the classical path.

**Verification**
- Run a round-trip unit test (encapsulate, then decapsulate) and a known-answer test from the library.
- Run an interoperability test with a second implementation (for example, the OpenSSL 3.5 CLI).
- python3 scripts/pqc.py scan . --only code  # classical finding gone, ML-KEM positive present

**Acceptance**
- All key exchange in this component uses ML-KEM-1024 (CNSA), or ML-KEM-768 or higher (NIST).
- The wire format has an algorithm identifier. The classical path is removed, or its removal has a date.

**Rollback**
- Put the new algorithm behind a feature flag. Keep decrypt-only support for old ciphertexts.

<details><summary>go</summary>

```
import "crypto/mlkem"   // Go 1.24+
dk, _ := mlkem.GenerateKey1024()
ek := dk.EncapsulationKey()          // send ek.Bytes() to peer
shared, ct := ek.Encapsulate()          // sender
shared2, _ := dk.Decapsulate(ct)        // receiver
```
</details>

<details><summary>java</summary>

```
// JDK 24+ (JEP 496); note JDK 24 private-key encoding differs from JDK 25+ - prefer 25 LTS
KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM");
g.initialize(NamedParameterSpec.ML_KEM_1024);
KeyPair kp = g.generateKeyPair();
KEM kem = KEM.getInstance("ML-KEM");
KEM.Encapsulated e = kem.newEncapsulator(kp.getPublic()).encapsulate();
SecretKey k = e.key(); byte[] ct = e.encapsulation();
SecretKey k2 = kem.newDecapsulator(kp.getPrivate()).decapsulate(ct);
```
</details>

<details><summary>csharp</summary>

```
// .NET 10 (check MLKem.IsSupported: depends on the platform crypto library)
using MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
byte[] ek = kem.ExportEncapsulationKey();
using MLKem peer = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, ek);
peer.Encapsulate(out byte[] ct, out byte[] shared);
byte[] shared2 = kem.Decapsulate(ct);
```
</details>

<details><summary>c</summary>

```
/* OpenSSL >= 3.5 */
EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-1024");
EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
EVP_PKEY_encapsulate_init(ctx, NULL);
EVP_PKEY_encapsulate(ctx, ct, &ctlen, ss, &sslen);
/* receiver: EVP_PKEY_decapsulate_init + EVP_PKEY_decapsulate */
```
</details>

<details><summary>python</summary>

```
# pyca/cryptography >= 47 (needs an AWS-LC / BoringSSL backend build):
#   sk = MLKEM1024PrivateKey.generate(); ss, ct = sk.public_key().encapsulate(); sk.decapsulate(ct)
# or liboqs-python; use a FIPS 140-3 validated module where required
import oqs
with oqs.KeyEncapsulation('ML-KEM-1024') as rx:
    pk = rx.generate_keypair()
    with oqs.KeyEncapsulation('ML-KEM-1024') as tx:
        ct, ss = tx.encap_secret(pk)
    ss2 = rx.decap_secret(ct)
```
</details>

<details><summary>javascript</summary>

```
// Node.js builds with ML-KEM support (check your version's crypto docs)
const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-1024');
const { sharedKey, ciphertext } = crypto.encapsulate(publicKey);
const shared2 = crypto.decapsulate(privateKey, ciphertext);
```
</details>

<details><summary>rust</summary>

```
// aws-lc-rs
use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024};
let dk = DecapsulationKey::generate(&ML_KEM_1024)?;
let ek = dk.encapsulation_key()?;
let (ct, ss) = ek.encapsulate()?;
let ss2 = dk.decapsulate(ct)?;
```
</details>

<details><summary>swift</summary>

```
// CryptoKit (iOS 26 / macOS 26)
let sk = try MLKEM1024.PrivateKey()
let r = try sk.publicKey.encapsulate()   // r.sharedSecret, r.encapsulated
let ss = try sk.decapsulate(r.encapsulated)
```
</details>

References: FIPS 203; RFC 9180 HPKE + ML-KEM drafts; RFC 9958 sections 9 and 15.5; NSA PP-26-4956 action 5

## `web-push` - Web Push: keep secrets out of push payloads; adopt HPKE with ML-KEM when browsers ship it

NSA action 5. RFC 8291 encrypts each push payload with ECDH on P-256. This is a classical key exchange on a curve that NSA PP-26-4956 names. The ciphertext goes through the push service of the browser vendor (for example FCM, Mozilla autopush, Apple). The content key also depends on the 16-byte auth secret of the subscription (RFC 8291 section 3.3). The browser gives this secret only to the application server.

The push service, or anyone who records push traffic, cannot decrypt a payload if they break only ECDH. Thus Web Push alone is not a harvest-now-decrypt-later exposure (data that an attacker records today and decrypts later). The other protections of a payload are that auth secret and how little the payload carries. RFC 8292 VAPID keys are ES256. The application cannot change the algorithm alone, because browsers and push services must support a post-quantum scheme first. Thus the work that you can do now is defense in depth, which means less data in the payload.

**Prerequisites**
- List each field that each push payload carries. Classify each field as credentials, message text or identifiers.
- List the consumers of the payload: the web service worker, native apps and push relays.

**Steps**
1. Remove credentials from the payload. Send no access tokens and no session secrets through a push service. The client uses the session or the token that it already holds.
2. Send a content-free push (a notification ID or a 'fetch now' signal). The client fetches the content over TLS, where you control post-quantum key exchange.
3. If text must stay in the payload, keep it short and non-sensitive (no private message bodies).
4. Treat the auth secret of each subscription as a credential, because it keeps recorded payloads unreadable. It arrives with the subscription over the TLS of your API (use hybrid ML-KEM there, see tls-config). The application stores it with the subscription. Never log it. Never give it to third parties.
5. Track draft-thomson-webpush-hpke (individual draft, July 2026). It replaces RFC 8291 with HPKE and makes the MLKEM768-X25519 hybrid mandatory to implement. After browsers and push services support it, add it behind a capability check. Keep RFC 8291 for older subscriptions.
6. VAPID supports only ES256. Keep the private key in a secrets manager or a KMS. Document a rotation. With a forged VAPID token, an attacker can push to subscriptions that the attacker already knows, but cannot read payloads.

**Verification**
- In a test environment, decrypt one captured push payload. Confirm that it carries no token and no message text.
- Run an end-to-end test. Confirm that the client still shows the notification after it fetches the notification over TLS.
- python3 scripts/pqc.py scan . --only code  # Web Push findings stay until HPKE push ships; the payload review is the evidence for this workstream

**Acceptance**
- Push payloads contain no credentials.
- Payloads carry only identifiers, or text that the product owner accepts as public within its secrecy period.
- A tracked item exists for the adoption of Web Push with HPKE and ML-KEM.

**Rollback**
- Put the content-free payload behind a feature flag. For clients that cannot fetch, fall back to the old payload.

References: RFC 8291; RFC 8292; draft-thomson-webpush-hpke-00; draft-ietf-hpke-pq; NSA PP-26-4956 action 5

## `sig-code` - Replace classical signatures in code with ML-DSA (ML-DSA-87 for CNSA 2.0)

NSA action 5. After a cryptographically relevant quantum computer (CRQC) exists, an attacker can forge signatures (RSA, ECDSA, EdDSA). Long-lived signatures (documents, artifacts, licenses, firmware) and trust anchors have priority.

**Prerequisites**
- Use a library that supports post-quantum algorithms.
- Make an inventory of the verifiers. Record who verifies these signatures and if they can upgrade.

**Steps**
1. First decide if a signature is necessary. If the signer is also the only verifier (sessions, cookies, internal state), use HMAC-SHA-256 or an AEAD (HMAC-SHA-384 for CNSA 2.0). These are quantum-safe today, and they are small. Keep signatures where a third party must verify.
2. Compare the sizes with each limit on the path (records, headers, URLs, cookies, packets, device memory). ML-DSA-44, ML-DSA-65 and ML-DSA-87 signatures are 2,420, 3,309 and 4,627 bytes. Their public keys are 1,312, 1,952 and 2,592 bytes. An Ed25519 signature is 64 bytes and its public key is 32 bytes.
3. Add algorithm identifiers and key IDs to the signed formats.
4. Where possible, generate the ML-DSA-87 keys in a KMS or an HSM (AWS KMS has ML_DSA_87, check other providers).
5. Sign the full message (pure ML-DSA or SLH-DSA). If you hash the message first, a hash collision becomes a forgery again (RFC 9958 section 10.4). This applies to HashML-DSA and to a hash that you compute before the call to the signer. Use a pre-hash only where an HSM link or a message size makes it necessary.
6. Sign with the classical algorithm and with ML-DSA while verifiers migrate. Verifiers accept either signature and prefer ML-DSA.
7. Where verifiers require both signatures (a hybrid or a composite), generate new component keys. Use an explicitly defined pair. If you use an existing RSA or ECDSA key as a component, an attacker can remove the ML-DSA half. The attacker can then present the data as signed by the classical key alone (RFC 9958 section 13.3.3).
8. FN-DSA signing (draft FIPS 206) leaks through side channels unless the platform has constant-time 64-bit floating point. Prefer ML-DSA on devices that are exposed to physical measurement.
9. BBS selective-disclosure credentials (bbs-2023) have no standardized post-quantum replacement yet. A quantum computer can forge them, but the privacy of proofs already shown stays intact (RFC 9958 section 4). Keep credential lifetimes short, so that you can issue the credentials again under a post-quantum scheme. Track the W3C work and the IETF CFRG work.
10. Change the verifiers so that they require ML-DSA. Then stop classical signing.
11. Sign the long-lived artifacts again.

**Verification**
- Run unit tests for sign and verify. Verify the signatures with a second implementation (OpenSSL CLI).
- Confirm that the verifier rejects classical-only signatures after the cutover date.

**Acceptance**
- Signing uses ML-DSA-87 (CNSA), or ML-DSA-65 or higher (NIST), or a MAC where no third party verifies.
- All verifiers are upgraded, and none accepts classical-only signatures after the cutover date.

**Rollback**
- During the period with both signatures, revert the verifiers. You do not need to sign again.

<details><summary>java</summary>

```
// JDK 24+ (JEP 497)
KeyPairGenerator g = KeyPairGenerator.getInstance("ML-DSA");
g.initialize(NamedParameterSpec.ML_DSA_87);
KeyPair kp = g.generateKeyPair();
Signature s = Signature.getInstance("ML-DSA");
s.initSign(kp.getPrivate()); s.update(msg);
byte[] sig = s.sign();
```
</details>

<details><summary>csharp</summary>

```
// .NET 10 (check MLDsa.IsSupported)
using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
byte[] sig = key.SignData(msg);
bool ok = key.VerifyData(msg, sig);
```
</details>

<details><summary>go</summary>

```
// Go 1.27+: crypto/mldsa
sk, _ := mldsa.GenerateKey(mldsa.MLDSA87())
sig, _ := sk.Sign(nil, msg, nil)
err := mldsa.Verify(sk.PublicKey(), msg, sig, nil)
// older Go: github.com/cloudflare/circl/sign/mldsa/mldsa87 (GenerateKey / SignTo / Verify)
```
</details>

<details><summary>c</summary>

```
/* OpenSSL >= 3.5 */
EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-87");
EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-87", NULL);
EVP_PKEY_sign_message_init(c, alg, NULL);
EVP_PKEY_sign(c, sig, &siglen, msg, msglen);
```
</details>

<details><summary>python</summary>

```
# pyca/cryptography >= 47 (AWS-LC / BoringSSL backend) also offers ML-DSA; or liboqs-python:
import oqs
with oqs.Signature('ML-DSA-87') as signer:
    pk = signer.generate_keypair(); sig = signer.sign(msg)
with oqs.Signature('ML-DSA-87') as v:
    assert v.verify(msg, sig, pk)
```
</details>

<details><summary>javascript</summary>

```
// Node.js builds with ML-DSA support (check your version's crypto docs)
const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-87');
const sig = crypto.sign(null, msg, privateKey);
const ok = crypto.verify(null, msg, publicKey, sig);
```
</details>

<details><summary>swift</summary>

```
// CryptoKit (iOS 26 / macOS 26)
let sk = try MLDSA87.PrivateKey()
let sig = try sk.signature(for: msg)
let ok = sk.publicKey.isValidSignature(sig, for: msg)
```
</details>

<details><summary>rust</summary>

```
// RustCrypto `ml-dsa` crate or aws-lc-rs ML-DSA (check feature flags / stability)
```
</details>

<details><summary>aws</summary>

```
aws kms create-key --key-spec ML_DSA_87 --key-usage SIGN_VERIFY
aws kms sign --key-id KEY --message fileb://msg --message-type RAW --signing-algorithm ML_DSA_SHAKE_256
```
</details>

<details><summary>openssl</summary>

```
openssl genpkey -algorithm ML-DSA-87 -out k.pem
openssl pkeyutl -sign -inkey k.pem -rawin -in msg -out msg.sig
```
</details>

References: FIPS 204; NSA PP-26-4956 action 5; RFC 9958 sections 10 and 13; IAB post-quantum authentication workshop, Prague 2026-10 (IETF blog, 2026-11-12)

## `jwt-signing` - JWT / JOSE: plan ML-DSA signing; protect JWE key agreement first

NSA action 5. With a cryptographically relevant quantum computer (CRQC), an attacker can forge RS*, ES*, PS* and EdDSA tokens. An attacker can record JWE data with RSA-OAEP or ECDH-ES today and decrypt it later (harvest-now-decrypt-later). Thus JWE should move first.

**Prerequisites**
- Get the roadmap of the IdP or the authentication library for ML-DSA in JOSE (AKP key type, ML-DSA-* alg values).
- Automate the JWKS rotation.

**Steps**
1. If the issuer is also the only verifier (session tokens, service-internal state), change to HS256 (HS384 for CNSA 2.0). Use a managed secret, such as a KMS HMAC key. As an alternative, change to an opaque reference. These options are quantum-safe today and do not change the token size.
2. Shorten the token lifetimes. Automate the JWKS key rotation. This gives agility now at a low cost.
3. Make the verifiers select keys by kid and alg from the JWKS (no hard-coded algorithms).
4. Before you pilot ML-DSA, measure the token size. An ML-DSA-65 signature alone is 3,309 bytes (approximately 4.4 KB in base64url). That is more than a browser cookie holds (approximately 4 KB). Thus it can be necessary to move tokens in cookies or URLs to headers or to server-side references.
5. For JWE, when your library supports it, replace RSA-OAEP and ECDH-ES with a scheme based on ML-KEM. As an alternative, move confidentiality to TLS with post-quantum groups.
6. Pilot ML-DSA-signed tokens for internal service-to-service authentication.
7. After relying parties verify ML-DSA, change the IdP signing to ML-DSA.

**Verification**
- In staging, confirm that a token from the IdP validates through the JWKS with the new alg.

**Acceptance**
- JWE uses no classical-only key exchange.
- Verifiers are algorithm-agile through the JWKS.
- Tokens that only their issuer verifies use HMAC and not a classical signature.

**Rollback**
- Keep the old key in the JWKS until all tokens signed with it expire.

<details><summary>javascript</summary>

```
// verify with JWKS + allowed algorithm list, never a single pinned alg
jwtVerify(token, createRemoteJWKSet(new URL(jwksUrl)), { algorithms: ['ES384', /* 'ML-DSA-87' */] })
```
</details>

References: IETF COSE/JOSE ML-DSA drafts; NSA PP-26-4956 action 5; IAB post-quantum authentication workshop, Prague 2026-10 (IETF blog, 2026-11-12)

## `kms` - Cloud KMS / HSM keys: move asymmetric keys to PQ key specs

NSA action 5. Data encrypted with AES-256 is not at risk. The risk depends on how its data keys are wrapped. An attacker can harvest keys wrapped with RSA-OAEP, ECIES or asymmetric KMS wrapping now, and unwrap them later. This is not possible with symmetric (AES-256) envelope encryption. Asymmetric KMS signing keys are exposed to forgery.

**Prerequisites**
- Confirm that the provider supports ML-DSA and ML-KEM key specs in your regions.
- List the consumers of each key (key policy, IAM grants, CloudTrail usage).

**Steps**
1. Create a post-quantum key (for example, AWS KMS ML_DSA_87) next to the classical key.
2. Update the signers so that they use the new key. Update the verifiers so that they accept both keys during the transition.
3. For RSA decrypt keys and wrap keys, move to symmetric AES-256 envelope encryption or to ML-KEM key specs (AWS KMS ML_KEM_1024 with ENCAPSULATE_DECAPSULATE, GCP ml-kem-1024).
4. Schedule the deletion of the classical key after the transition window.

**Verification**
- aws kms describe-key --key-id KEY --query KeyMetadata.KeySpec

**Acceptance**
- No asymmetric classical KMS key is in use for new signatures or new key wrapping.

**Rollback**
- Keep the classical key (disabled, not deleted) until the transition is complete.

<details><summary>aws</summary>

```
resource "aws_kms_key" "sign" {
  customer_master_key_spec = "ML_DSA_87"
  key_usage = "SIGN_VERIFY"
}
```
</details>

<details><summary>gcp</summary>

```
# Cloud KMS: list PQ algorithms available in your location, then create a new key version
gcloud kms keys create sign-pq --keyring KR --location LOC --purpose asymmetric-signing --default-algorithm pq-sign-ml-dsa-87
```
</details>

<details><summary>azure</summary>

```
# Key Vault / Managed HSM: confirm PQ key types for your SKU before planning
```
</details>

References: Provider KMS documentation; NSA PP-26-4956 action 5

## `runtime-upgrade` - Upgrade runtimes / base images to PQ-capable versions

NSA action 5. Most post-quantum support comes with the runtime. OpenSSL 3.5 has ML-KEM, ML-DSA and hybrid TLS groups. Go 1.24 has crypto/mlkem and X25519MLKEM768, Go 1.26 has SecP384r1MLKEM1024, and Go 1.27 has crypto/mldsa. JDK 24 and later have the ML-KEM and ML-DSA APIs, and JDK 27 has hybrid TLS. Other runtimes with support are .NET 10, Node.js 24.7 or later, and Python 3.15 (ssl groups).

**Prerequisites**
- Prepare a regression test suite.
- Prepare a catalog of the container base images.

**Steps**
1. Upgrade the runtime or the base image. Debian trixie, Alpine 3.22 or later and UBI 10 include OpenSSL 3.5.
2. Build again and run the tests. If you run a validated module, examine the effects on FIPS mode.
3. Run openssl list -kem-algorithms | grep -i ml-kem to confirm the post-quantum capability.
4. Pin the minimum versions in CI. Make the build fail on older images.

**Verification**
- openssl version && openssl list -kem-algorithms | grep -i mlkem
- go version
- java -version

**Acceptance**
- All images and runtimes are at or above the minimum version that supports post-quantum algorithms.

**Rollback**
- Pin the previous image tag.

<details><summary>docker</summary>

```
FROM debian:trixie-slim   # OpenSSL 3.5
# or: FROM alpine:3.22 / registry.access.redhat.com/ubi10
```
</details>

<details><summary>go</summary>

```
go 1.26   // go.mod: SecP384r1MLKEM1024 TLS; 1.27 for crypto/mldsa
```
</details>

<details><summary>java</summary>

```
# JDK 25 LTS for ML-KEM / ML-DSA APIs; JDK 27+ for hybrid PQ TLS groups (JEP 527)
```
</details>

References: OpenSSL 3.5 release notes; Go 1.24 / 1.26 / 1.27 release notes; JEP 496 / 497 / 527

## `pre-standard-pq` - Replace pre-standard PQ (Kyber / Dilithium / draft hybrids) with FIPS 203/204

NSA action 5. Round-3 Kyber and Dilithium, and also X25519Kyber768Draft00, do not interoperate with the final standards. Clients and libraries now remove them.

**Prerequisites**
- Use a library version that implements the final ML-KEM and ML-DSA.

**Steps**
1. Upgrade liboqs, BouncyCastle or CIRCL to a version with ML-KEM and ML-DSA.
2. Rename the algorithms. Kyber1024 becomes ML-KEM-1024. Dilithium5 becomes ML-DSA-87.
3. In TLS, replace X25519Kyber768Draft00 (0x6399) with X25519MLKEM768 (0x11EC) or SecP384r1MLKEM1024.
4. Generate the keys again, because the formats are different. Run the interoperability tests again.

**Verification**
- python3 scripts/pqc.py scan .  # no pq-prestandard findings

**Acceptance**
- No pre-standard algorithm identifier remains.

**Rollback**
- A rollback is not applicable. Clients and libraries withdraw the draft algorithms.

References: FIPS 203; FIPS 204

## `pq-param-upgrade` - Raise PQ parameters to CNSA 2.0 levels

NSA action 5. ML-KEM-512, ML-KEM-768, ML-DSA-44, ML-DSA-65, SLH-DSA and X25519MLKEM768 are NIST post-quantum algorithms, but CNSA 2.0 does not include them.

**Prerequisites**
- Confirm that the peers support the higher parameter set.

**Steps**
1. Replace ML-KEM-512 and ML-KEM-768 with ML-KEM-1024.
2. Replace ML-DSA-44 and ML-DSA-65 with ML-DSA-87.
3. Replace SLH-DSA with ML-DSA-87 (general use), or with LMS or XMSS (firmware).
4. In TLS, put SecP384r1MLKEM1024 before X25519MLKEM768. Keep X25519MLKEM768 for public interoperability.

**Verification**
- Run the scan and the probe again with --profile cnsa2.

**Acceptance**
- The finding status becomes pq-safe under the cnsa2 profile.

**Rollback**
- The lower parameter set stays acceptable to NIST while the peers upgrade.

References: CNSA 2.0 algorithm table

## `hand-written-pq` - Replace hand-written ML-KEM / ML-DSA with a vetted library or KMS/HSM API

NSA action 5. The code implements lattice arithmetic itself (NTT, Barrett or Montgomery reduction, compression, sampling) and does not call a vetted implementation. This code did not get the review, the constant-time checks and the known-answer tests that libraries get. KyberSlash (2024) showed that one secret-dependent division leaks the key. It affected several Kyber implementations, and the reference code was one of them.

The code also fixes the algorithm in application code. Thus, for a parameter change or a security fix, you must edit and deploy that code again. This defeats cryptographic agility. Participants at the IAB post-quantum authentication workshop warned that AI coding agents that implement primitives themselves undermine cryptographic agility.

**Prerequisites**
- Find who added the code and why (git log or git blame). List its callers, and the keys and the data that it protects.
- Select the replacement: the platform library, a FIPS 140-3 validated module where required, or a KMS or HSM API (kms). Platform libraries are OpenSSL 3.5 or later, Go crypto/mlkem, JDK 24 or later, .NET 10, aws-lc-rs and CryptoKit.

**Steps**
1. Replace the hand-written code. Do not patch it or tune it.
2. Route each caller through one small interface that takes an algorithm identifier (cryptographic agility).
3. Implement that interface with the vetted library or with a KMS or HSM call. For CNSA 2.0, use ML-KEM-1024 and ML-DSA-87. The kex-code (ML-KEM) and sig-code (ML-DSA) playbooks have snippets for each language.
4. Examine the key formats and the wire formats. Libraries use different private key formats (a 64-byte seed or the expanded FIPS 203 or 204 key). Generate again the keys that the hand-written code made, unless they round-trip.
5. Where an attacker can time the hand-written code, rotate the keys that this code generated or used.
6. Delete the hand-written arithmetic (NTT, reduction, zetas tables, compression, sampling).
7. Tell the AI coding agents that work on this code to call the library and never to implement primitives.

**Verification**
- python3 scripts/pqc.py scan . --only code  # no ANY-PQ-HANDWRITTEN findings
- Confirm that the known-answer tests of the library (or NIST ACVP vectors) pass through the new interface.
- Confirm that keys, ciphertexts and signatures interoperate with a second implementation (for example, the OpenSSL 3.5 CLI).

**Acceptance**
- No hand-written ML-KEM or ML-DSA arithmetic exists outside vendored, vetted libraries.
- Each post-quantum operation goes through the vetted library, a KMS or an HSM, behind an algorithm identifier.

**Rollback**
- Keep the old code behind a flag, for decapsulate and verify only, until the stored data and the peers move. Then delete it.

References: FIPS 203; FIPS 204; KyberSlash (Bernstein et al., 2024); NSA PP-26-4956 action 5; IAB post-quantum authentication workshop, Prague 2026-10 (IETF blog, 2026-11-12)

## `pq-storage` - Widen storage sized for classical keys and signatures

NSA action 5. Post-quantum public keys and signatures are tens of times larger than classical ones. An ML-DSA-65 public key is 1,952 bytes and its signature is 3,309 bytes. An Ed25519 public key is 32 bytes and its signature is 64 bytes. A database column or a fixed-size field declared for the classical size rejects the new value or silently truncates it. Thus the migration fails at the database and not in the cryptography code, and often first in production.

It is cheap to widen a column now and slow to widen it later. Large tables need online migrations, and each API, cache and device on the path has its own limit.

**Prerequisites**
- List each reader and each writer of the column (services, ETL, reports, backups, replicas). Record the size of the table. Where the table is large, select an online migration.

**Steps**
1. Confirm what the column holds. The finding applies to an asymmetric public key or a signature. It does not apply to a fingerprint, a key ID, an HMAC, a password hash or user text. If the finding does not apply, annotate it as false_positive.
2. Size the column for the target algorithm in its encoding. For ML-DSA-65, a public key is 1,952 bytes (2,604 base64 characters) and a signature is 3,309 bytes (4,412). For ML-DSA-87 (CNSA 2.0), the sizes are 2,592 bytes (3,456) and 4,627 bytes (6,172). Hex encoding doubles the number of bytes. Hybrid keys and composite keys add the classical part. SLH-DSA signatures are from 7,856 to 49,856 bytes. Prefer an unbounded type (TEXT, bytea, BLOB, VARBINARY(MAX)). Store an algorithm identifier next to the value.
3. Change the model and release the migration together. An ORM annotation alone does not alter an existing table.
4. Widen large tables without downtime. PostgreSQL widens varchar, or changes it into text, without a rewrite. On MySQL, use an online schema-change tool (gh-ost, pt-online-schema-change). In other cases, use expand and contract. Add the wide column and backfill it. Move the reads and the writes. Then drop the old column.
5. Follow the value along the full path. Examine API validators and form validators, and protobuf or nanopb max_size. Examine caches and queues with item limits, log fields and audit fields, and HSM object limits. Examine QR codes, NFC tags and other small transports.
6. Never hard-code key lengths, signature lengths or buffer lengths in application code. Get them from the library for the algorithm in use.

**Verification**
- In staging, store a real ML-DSA-65 public key and signature through the application, in the encoding of the column (ML-DSA-87 under CNSA 2.0). Read them back. Compare them byte for byte.
- python3 scripts/pqc.py scan . --only code  # no ANY-PQ-STORAGE findings

**Acceptance**
- Each column and each field that holds a public key or a signature accepts the target size in its encoding, or is unbounded.
- Each key and each signature has an algorithm identifier next to it.

**Rollback**
- A wider column is backward compatible. Keep the wider column. Roll back the application and not the schema.

<details><summary>sql</summary>

```
-- PostgreSQL: varchar -> text needs no table rewrite
ALTER TABLE devices ALTER COLUMN public_key TYPE text;
-- MySQL (large tables: gh-ost or pt-online-schema-change)
ALTER TABLE devices MODIFY public_key TEXT NOT NULL;
-- and the algorithm next to the value
ALTER TABLE devices ADD COLUMN public_key_alg varchar(64);
```
</details>

<details><summary>liquibase</summary>

```
<modifyDataType tableName="devices" columnName="public_key" newDataType="TEXT"/>
```
</details>

<details><summary>rails</summary>

```
change_column :devices, :public_key, :text, null: false
# change_column redefines the column: restate null: and default:
```
</details>

<details><summary>django</summary>

```
public_key = models.TextField()
# then: python manage.py makemigrations && python manage.py migrate
```
</details>

<details><summary>sqlalchemy</summary>

```
# Alembic
op.alter_column("devices", "public_key", type_=sa.Text(),
                existing_type=sa.String(255), existing_nullable=False)
```
</details>

<details><summary>prisma</summary>

```
publicKey String @db.Text
// then: npx prisma migrate dev --name widen_public_key
```
</details>

<details><summary>laravel</summary>

```
$table->text('public_key')->change();
```
</details>

<details><summary>jpa</summary>

```
@Column(name = "public_key", columnDefinition = "text")
private String publicKey;
// plus the Flyway / Liquibase migration that widens the existing column
```
</details>

<details><summary>efcore</summary>

```
[MaxLength(8192)]
public string PublicKey { get; set; }
// then: dotnet ef migrations add WidenPublicKey
```
</details>

<details><summary>nanopb</summary>

```
bytes public_key = 1 [(nanopb).max_size = 2592];  // ML-DSA-87
// or leave max_size off: the field becomes a callback
```
</details>

References: FIPS 204 (ML-DSA sizes); FIPS 205 (SLH-DSA sizes); NSA PP-26-4956 action 5; pqc101.com (2026-12-03): sizes and the checks that catch migrations out

## `hd-wallet` - Protect extended keys and plan HD wallet derivation for post-quantum signatures

NSA action 5. A BIP-32 wallet derives each key from one seed. A non-hardened child key is the parent key plus HMAC-SHA512(chain code, parent public key || index). The extended public key (xpub) holds the public key and the chain code. These two values are sufficient to compute that offset. An xpub holds the public key itself, not a hash of it.

If an attacker holds an xpub and breaks that one key with a quantum computer, the attacker has each non-hardened private key under it. This is also true for addresses that never spent. A leaked child private key does the same with no quantum computer. BIP-32 warns that an xpub and one non-hardened child private key give the parent private key.

An xpub is not on-chain and is not a receive address. It is at risk only where a copy exists. But xpubs are copied to watch-only servers, payment processors and backups and kept for years. Thus a copy that an attacker takes today is sufficient.

Hardened derivation and the seed stay secure, because they pass the parent private key through HMAC-SHA512. ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) define no public child derivation. Thus no standardized post-quantum equivalent exists for the derivation of new addresses from an xpub. Constructions exist only as research.

**Prerequisites**
- List each wallet and its derivation paths. List each system that stores or receives its extended public keys and descriptors.

**Steps**
1. Start with an extended private key (xprv, tprv, ...) in the repository. Each key under it is compromised today, and the algorithm does not change that. You cannot revoke a wallet key. Create a new seed offline. Move the funds to it. Then delete the file. Purge it from the git history. Add secret scanning. A testnet key is important only if its seed is also in use on mainnet.
2. Find each copy of each xpub and each descriptor. Look on watch-only servers and payment servers. Look in databases, backups, logs, analytics and support tools. Look in PSBT files, third-party APIs and block explorers.
3. Treat an xpub as confidential. Apply access control and encryption at rest, as for other key material. Never put it in logs, URLs or source. Load it from a secrets manager.
4. Keep a hardened level between the seed and each exported xpub. This is the account level of BIP-44, 49, 84 and 86: m/purpose'/coin'/account'. Never export a master key or a key above a non-hardened step. Give each service or counterparty its own hardened account, so that one xpub exposes one account.
5. Do not reuse addresses. An output that holds only a hash of the key (P2PKH, P2WPKH, P2WSH) reveals the key when the owner spends it. A Taproot output, a reused address and an account-model chain publish the key. The hash protects an address only while the xpub above it stays private.
6. Shor's algorithm does not apply to a BIP-39 seed. A 12-word seed has 128 bits of entropy, which is the level of AES-128 (NIST category 1). Grover's search is a threat to it only in an idealized model. Where CNSA 2.0 applies, use 24 words (256 bits), because CNSA 2.0 requires AES-256 strength.
7. Plan address generation that needs no public derivation. Let the signing device export batches of addresses, which the servers then give out. Store the algorithm and the derivation scheme next to each key, so that you can add a post-quantum scheme.
8. Follow the migration of the chain itself. Wallet signatures change only when the protocol changes. For Bitcoin, BIP-360 is a draft and defines no post-quantum signature scheme. Keep the seeds and the derivation records, because migration proposals and recovery proposals start from them.

**Verification**
- python3 scripts/pqc.py scan . --only material  # no KEY-XPRV-IN-REPO; each KEY-XPUB left is triaged
- Confirm that each exported xpub is a hardened account key, and that no two services share one.

**Acceptance**
- No extended private key is in the repository or in its history. The funds of each key that was there are moved.
- Each copy of an xpub or a descriptor has an owner, access control and encryption at rest.
- A written plan exists for address generation without public derivation.

**Rollback**
- No rollback exists for a leaked extended key. The exposure stops only when you move the funds.

<details><summary>wallet</summary>

```
# Bitcoin Core: the descriptors a wallet holds, each key with its origin path
bitcoin-cli listdescriptors
# [d34db33f/84h/0h/0h]xpub.../0/*  -> the xpub sits below three hardened steps: an account key
# xpub.../84/0/0/*                 -> no hardened step: this xpub covers the whole wallet
```
</details>

<details><summary>git</summary>

```
git filter-repo --invert-paths --path path/to/wallet-file   # coordinate: rewrites history
# purging does not un-leak the key: move the funds to a new seed first
```
</details>

References: BIP-32; BIP-39; SLIP-132; BIP-360 (draft); FIPS 204; FIPS 205; IACR ePrint 2026/380 (lattice HD wallets; research); NSA PP-26-4956 action 5

## `weak-hash` - Replace MD5 / SHA-1 (and SHA-256 under CNSA 2.0) in security uses

NSA action 5. Collision attacks on MD5 and SHA-1 work today. CNSA 2.0 requires SHA-384 or SHA-512.

**Prerequisites**
- Classify each use as security or non-security. Security uses are signatures, MACs and the integrity of untrusted input. Non-security uses are cache keys, ETags and deduplication. Triage the non-security uses as accepted.

**Steps**
1. For security uses, change to SHA-384 or SHA-512 (or SHA3-384 or SHA3-512). For an HMAC, use HMAC-SHA-384.
2. For passwords, use a password hash (Argon2id, scrypt or PBKDF2-SHA-512) and not a bare digest.
3. Store an algorithm identifier next to each stored digest, for the migration.
4. For non-security uses, annotate them as accepted (pqc.py annotate ... --triage accepted_risk).

**Verification**
- Update the unit tests. Confirm that the scan shows no MD5 or SHA-1 in security paths.

**Acceptance**
- No MD5 or SHA-1 is in security-relevant code.

**Rollback**
- Compute both digests during the migration of stored digests.

<details><summary>python</summary>

```
hashlib.sha384(data).hexdigest()
```
</details>

<details><summary>go</summary>

```
sum := sha512.Sum384(data)
```
</details>

<details><summary>java</summary>

```
MessageDigest.getInstance("SHA-384")
```
</details>

<details><summary>javascript</summary>

```
crypto.createHash('sha384').update(data).digest('hex')
```
</details>

<details><summary>csharp</summary>

```
SHA384.HashData(data)
```
</details>

References: NIST SP 800-131A; CNSA 2.0

## `weak-cipher` - Replace weak/legacy symmetric ciphers with AES-256-GCM

NSA action 5. DES, 3DES, RC4, Blowfish and ECB mode are weak today. CNSA 2.0 requires AES-256.

**Prerequisites**
- Make an inventory of the data that is encrypted under the old cipher.

**Steps**
1. Use AES-256-GCM with unique 96-bit nonces. Where nonce reuse is a risk, use AES-256-GCM-SIV.
2. Give the ciphertext formats a version. Encrypt the stored data again, either on access or in a backfill job.
3. Remove the legacy suites from the TLS and SSH cipher lists.

**Verification**
- Confirm that the scan shows no weak-cipher findings.

**Acceptance**
- All new encryption uses AES-256.

**Rollback**
- Keep decrypt-only support for legacy ciphertexts until you encrypt them again.

<details><summary>python</summary>

```
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key = AESGCM.generate_key(bit_length=256)
```
</details>

<details><summary>go</summary>

```
block, _ := aes.NewCipher(key32) // 32-byte key
aead, _ := cipher.NewGCM(block)
```
</details>

<details><summary>java</summary>

```
Cipher.getInstance("AES/GCM/NoPadding")  // 256-bit key
```
</details>

<details><summary>ssh</summary>

```
Ciphers aes256-gcm@openssh.com,aes256-ctr
```
</details>

References: CNSA 2.0; NIST SP 800-131A

## `ssh-hostkeys` - SSH host keys: remove DSA/small RSA, add ML-DSA host keys (OpenSSH 10.6+)

NSA action 5. Host-key signatures are exposed to forgery, not to harvest-now-decrypt-later (data that an attacker records today and decrypts later). Thus this work comes after the key exchange work. OpenSSH 10.6 (2026-10-06) enables ssh-mldsa44-ed25519 composite keys. These keys were experimental in 10.4 under @openssh.com names, so generate those keys again. Version 10.6p2 also accepts ssh-mldsa44-ed25519 as a signature algorithm for an SSH CA.

ML-DSA-44 is a NIST post-quantum algorithm, but CNSA 2.0 requires ML-DSA-87. NSA PP-26-4956 names Ed25519 and nistp256 host keys.

**Prerequisites**
- Make an inventory of the host keys, and of the use of known_hosts and the SSH CA.
- Use OpenSSH 10.6 or later on the servers, and on the clients that must verify ML-DSA host keys.

**Steps**
1. Remove ssh-dss host keys and RSA host keys smaller than 3072 bits.
2. Where servers run OpenSSH 10.6 or later, generate an ssh-mldsa44-ed25519 host key. List it first. Keep a classical host key for older clients.
3. As the classical fallback for older peers, use ecdsa-sha2-nistp384 (or RSA-3072 or larger with rsa-sha2-512), and not ssh-ed25519 or nistp256. This fallback is not quantum-resistant, but NSA PP-26-4956 does not name it.
4. Adopt short-lived SSH certificates, so that you change host-key algorithms centrally. From 10.6p2, the SSH CA itself can sign with ssh-mldsa44-ed25519.
5. For NSS, record ML-DSA-44 as interim (POA&M) until an ML-DSA-87 SSH profile is available.

**Verification**
- ssh -Q key | grep -i mldsa
- ssh -vv HOST exit 2>&1 | grep -i 'Server host key'
- python3 scripts/pqc.py probe --ssh HOST:22

**Acceptance**
- No DSA host key and no RSA host key smaller than 3072 bits remains.
- Each server on OpenSSH 10.6 or later offers an ML-DSA host key.
- The SSH CA distributes the host keys.

**Rollback**
- Keep the previous host key in the configuration until clients trust the new one.

<details><summary>ssh</summary>

```
# OpenSSH >= 10.6
ssh-keygen -t mldsa44-ed25519 -N '' -f /etc/ssh/ssh_host_mldsa44_ed25519_key
HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key
HostKey /etc/ssh/ssh_host_ecdsa_key        # ssh-keygen -t ecdsa -b 384 for older clients
HostKeyAlgorithms ssh-mldsa44-ed25519,ecdsa-sha2-nistp384,rsa-sha2-512
```
</details>

References: OpenSSH 10.4 / 10.6 / 10.6p2 release notes; CNSA 2.0; NSA PP-26-4956

## `ssh-keys` - SSH user keys: rotate weak keys, move to ML-DSA keys and an SSH CA

NSA action 5. User-key signatures are exposed to forgery. DSA keys and small RSA keys are weak today, and NSA PP-26-4956 names Ed25519 and P-256. OpenSSH 10.6 supports ssh-mldsa44-ed25519 user keys.

**Prerequisites**
- Make an inventory of authorized_keys.
- Record the OpenSSH version of each server that each key logs in to.

**Steps**
1. Revoke ssh-dss keys and RSA keys smaller than 3072 bits.
2. Where each target server runs OpenSSH 10.6 or later, issue ssh-mldsa44-ed25519 keys (ssh-keygen -t mldsa44-ed25519).
3. On other servers, use ecdsa-sha2-nistp384 keys. This is a fallback that the advisory does not name, and it is not a post-quantum step. Hardware-backed sk- keys (FIDO2) stop key theft today, but they use Ed25519 or P-256. Use them together with short-lived certificates. Plan the change to post-quantum keys.
4. Move to short-lived SSH certificates from a central SSH CA.
5. For commit-signing keys (git gpg.format=ssh), rotate them in the same way. Update allowed_signers.

**Verification**
- ssh-keygen -lf ~/.ssh/authorized_keys

**Acceptance**
- No DSA user key and no RSA user key smaller than 3072 bits remains.
- ML-DSA keys are in use wherever the servers support them.

**Rollback**
- Keep the old key in authorized_keys until you confirm the new one. Then remove the old key.

<details><summary>ssh</summary>

```
ssh-keygen -t mldsa44-ed25519 -C user@host     # OpenSSH >= 10.6
ssh-keygen -t ecdsa -b 384 -C user@host       # older servers
```
</details>

References: OpenSSH 10.6 release notes; NSA PP-26-4956

## `inventory` - Confirm and record cryptographic usage

NSA action 1. The presence of a library, or an ambiguous match, needs confirmation before you can plan the work.

**Steps**
1. Read the code at each location. Decide if it is security-relevant.
2. Annotate each item as confirmed (and classify it again), false_positive or test_only.
3. Record the owner and the data classification in .pqc/context.json.

**Verification**
- pqc.py annotate --finding ID --triage ...

**Acceptance**
- No inventory item without triage remains.

**Rollback**
- A rollback is not applicable.

References: NSA PP-26-4956 action 1

## `asset-vendor` - Vendor-dependent assets: obtain PQ roadmap, CBOM and upgrade path

NSA action 5. Appliances, HSMs, SaaS and embedded devices get post-quantum support only through vendor releases. From 2027-01-01, new NSS acquisitions must comply with CNSA 2.0.

**Prerequisites**
- Record the asset owner, the contract dates and the renewal dates.

**Steps**
1. Ask the vendor these questions in writing, and ask for dates. Which FIPS algorithms and parameter sets (ML-KEM-768, ML-KEM-1024, ML-DSA-65, ML-DSA-87, SLH-DSA, LMS, XMSS) does the asset have, and on which interfaces? Are they enabled by default or only supported? What is the roadmap for ML-KEM, ML-DSA, SLH-DSA and HQC? Can a software update or a firmware update change the algorithms, without a hardware refresh? What is the FIPS 140-3 status of the post-quantum module? Ask also for a CBOM.
2. If the vendor says 'quantum-proof' or 'quantum-safe' without a named algorithm and parameter set, treat that as no answer. Do not accept QKD as a substitute for post-quantum cryptography (NSA does not recommend QKD for NSS).
3. Ask for the full lead time, not only the patch date. The lead time includes replacement hardware, integration, testing and recertification (FIPS 140-3). Replacement hardware with post-quantum support can be TPMs, secure elements, smart cards and their readers. It can also be CPUs with post-quantum acceleration. Migration time is usually years (RFC 9958 section 7). Record it as upgradeability (assets.csv, or the component in context.json), so that the score includes it.
4. Add the contract clause to renewals and to new procurement (CNSA 2.0, FIPS 203-205).
5. Schedule the firmware upgrades into maintenance windows when the vendor publishes releases.
6. If the vendor gives no roadmap before the deadline, plan a replacement or move to asset-isolate.

**Verification**
- Confirm that you have the vendor CBOM.
- After the firmware upgrade, get probe evidence or configuration evidence. It must show that the algorithm is enabled, not only supported.

**Acceptance**
- Each vendor asset has a dated post-quantum roadmap or a replacement decision.

**Rollback**
- A rollback is not applicable.

<details><summary>procurement</summary>

```
Contract clause: 'Product shall support CNSA 2.0 algorithms (ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512) for all cryptographic functions by <date>, enabled by default, provide a CBOM naming each algorithm and parameter set, allow algorithm changes by software or firmware update without hardware replacement, give notice before any cryptographic change, and disable non-CNSA algorithms by configuration.'
```
</details>

References: NSA PP-26-4956 actions 5-6; CNSA 2.0 acquisition timeline; RFC 9958 section 7

## `asset-isolate` - Isolate and monitor systems that cannot be upgraded (POA&M)

NSA action 6. Some systems cannot move to post-quantum cryptography yet. Isolate these systems, monitor their live traffic for weak cryptography, and track them in a POA&M.

**Prerequisites**
- Record the asset owner, the data flows and the dependencies.

**Steps**
1. Segment the asset. Restrict who can reach it.
2. Tunnel its traffic through a path with post-quantum protection (a post-quantum VPN, or a TLS proxy with ML-KEM).
3. Monitor the asset. Alert on classical-only handshakes from the asset or to the asset (Zeek or Suricata TLS and SSH logs).
4. Record a POA&M entry: the risk, the compensating controls, the owner, the replacement date and the budget.
5. Review the entry each quarter. At end of life, replace the asset with CNSA 2.0 equipment.

**Verification**
- Review the network ACLs.
- Test the monitoring alert.
- Confirm that the POA&M entry is approved.

**Acceptance**
- The compensating controls are in place and documented, with an end date.

**Rollback**
- A rollback is not applicable.

<details><summary>zeek</summary>

```
# zeek: ssl.log 'curve' / ssh.log 'kex_alg' fields - alert when not ML-KEM based
```
</details>

References: NSA PP-26-4956 action 6

