"""Remediation playbooks: exact steps, per-platform snippets, verification, acceptance, rollback.

Keys match Finding.remediation. Snippet keys match Finding.language (code) or the platform token
of config rule ids (CFG-NGINX-* -> "nginx"). Library/API details move fast: rendered plans carry
VERIFY_NOTE (confirm API names and versions in current docs), and the agent should confirm versions before advising.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

VERIFY_NOTE = ("The snippets follow the vendor documentation as of 2026-12. Before you apply a snippet, confirm the "
               "API names and the minimum versions in the current documentation.")

def is_command(item: str) -> bool:
    """A verify item is a shell command unless it is a sentence (a capital first letter and a final period)."""
    return not (item[:1].isupper() and item.rstrip().endswith("."))


CNSA_KEM = "ML-KEM-1024"
CNSA_SIG = "ML-DSA-87"

PLAYBOOKS: Dict[str, Dict[str, Any]] = {
    # ------------------------------------------------------------------ action 2 (TLS / transport)
    "legacy-tls": {
        "title": "Disable SSLv3 / TLS 1.0 / TLS 1.1 and enable TLS 1.3",
        "action": 2,
        "why": "An attacker can exploit the legacy protocol versions today. These versions cannot negotiate a "
               "post-quantum key exchange. The ML-KEM hybrid groups need TLS 1.3.",
        "prereqs": ["Find the clients that still negotiate a TLS version lower than 1.2. Use the access logs or the "
                    "load balancer metrics. Tell the owners of these clients.",
                    "Confirm that the TLS library is OpenSSL 3.5 or later, Go 1.24 or later, or JDK 21 or later. A "
                    "current release of BoringSSL or AWS-LC is also sufficient."],
        "steps": ["Set the minimum protocol to TLS 1.2. If each client supports TLS 1.3, permit only TLS 1.3.",
                  "Where TLS 1.3 is opt-in, enable it explicitly.",
                  "For DTLS endpoints, move to DTLS 1.3 before you add post-quantum key shares or certificates. With "
                  "packet loss, DTLS 1.2 handshakes with large post-quantum flights stall much more frequently (a "
                  "simulation shown at the IAB workshop, 2026).",
                  "Remove the CBC, RC4 and 3DES cipher suites from the TLS 1.2 lists. Keep ECDHE with AES-256-GCM.",
                  "Reload the service. Monitor the handshake failure metrics for 24 to 48 hours.",
                  "Next, apply the tls-config workstream. It adds the post-quantum hybrid groups."],
        "snippets": {
            "nginx": "ssl_protocols TLSv1.2 TLSv1.3;   # TLSv1.3 only for NSS/CNSA endpoints\n"
                     "ssl_prefer_server_ciphers on;\n"
                     "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;",
            "apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3\n"
                      "SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",
            "haproxy": "global\n  ssl-default-bind-options ssl-min-ver TLSv1.2\n"
                       "  ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384",
            "aws": "# Terraform: pick a TLS 1.3 policy that includes ML-KEM (names contain 'PQ')\n"
                   "# aws elbv2 describe-ssl-policies --query \"SslPolicies[?contains(Name,'PQ')].Name\"\n"
                   "resource \"aws_lb_listener\" \"https\" {\n  ssl_policy = \"<TLS13 PQ policy from the query>\"\n}",
            "python": "ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)\n"
                      "ctx.minimum_version = ssl.TLSVersion.TLSv1_2   # TLSv1_3 for NSS\n",
            "go": "cfg := &tls.Config{MinVersion: tls.VersionTLS12} // tls.VersionTLS13 for NSS",
            "java": "SSLParameters p = sslContext.getDefaultSSLParameters();\n"
                    "p.setProtocols(new String[] {\"TLSv1.3\", \"TLSv1.2\"});",
            "javascript": "tls.createServer({ minVersion: 'TLSv1.2', ...opts })  // 'TLSv1.3' for NSS",
            "csharp": "SslServerAuthenticationOptions o = new() {\n"
                      "  EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 };",
        },
        "verify": ["openssl s_client -connect HOST:443 -tls1_1 </dev/null  # must fail",
                   "openssl s_client -connect HOST:443 -tls1_3 </dev/null 2>&1 | grep -E 'Protocol|Cipher'",
                   "python3 scripts/pqc.py probe --targets HOST:443"],
        "acceptance": ["No endpoint accepts SSLv3, TLS 1.0 or TLS 1.1, and the probe evidence is attached.",
                       "Current clients negotiate TLS 1.3 by default."],
        "rollback": ["Revert the protocol directive. Record an exception for the legacy clients, with an owner and an "
                     "end date."],
        "refs": ["NIST SP 800-52r2", "NSA PP-26-4956 action 2"],
    },
    "tls-config": {
        "title": "Enable hybrid ML-KEM key exchange on TLS 1.3 endpoints",
        "action": 2,
        "why": "An attacker can record TLS traffic today and decrypt it later with a quantum computer "
               "(harvest-now-decrypt-later). TLS key exchange is the main exposure of this type. NSA PP-26-4956 also "
               "names the curves that classical key exchange uses (X25519, P-256). It asks for TLS 1.3 with "
               "post-quantum or hybrid groups as RFC 10024 defines them. The CNSA 2.0 group is SecP384r1MLKEM1024."
               "\n\n"
               "X25519MLKEM768 has the widest client support, so enable it now on each endpoint. Add the CNSA group "
               "for NSS, and do not wait for one group before you start the other. A hybrid of a classical group and "
               "ML-KEM protects against a flaw in one of its two halves. It does not protect against a quantum "
               "attack on lattices, because a quantum computer also breaks the classical half. Because TLS "
               "negotiates groups by name, you can add a cross-family group (ML-KEM with HQC) by configuration after "
               "one becomes a standard.",
        "prereqs": ["Use a TLS stack that has ML-KEM groups. OpenSSL 3.5 or later, Go 1.24 or later and a current "
                    "BoringSSL or AWS-LC have them. So does rustls with aws-lc-rs. SecP384r1MLKEM1024 needs Go 1.26 "
                    "or later. On Java, hybrid TLS groups need JDK 27 or later (JEP 527).",
                    "Enable TLS 1.3 (see legacy-tls).",
                    "Test the load balancers and the middleboxes with the larger ClientHello (key shares of "
                    "approximately 1.2 to 1.6 KB)."],
        "steps": ["Upgrade the TLS library or the base image to a version that supports post-quantum algorithms "
                  "(runtime-upgrade).",
                  "Offer X25519MLKEM768 now on each endpoint that supports it. It is the most widely deployed hybrid "
                  "group.",
                  "Set the group preference in this order: SecP384r1MLKEM1024 (CNSA), then X25519MLKEM768 "
                  "(interoperability with browsers), then secp384r1. The group secp384r1 is the classical fallback "
                  "for clients without ML-KEM. No classical group resists a quantum computer. But secp384r1 is the "
                  "classical group that NSA PP-26-4956 does not name. It is also the CNSA 1.0 group for NSS. Thus, "
                  "where the clients permit it, remove the X25519 and P-256 fallbacks.",
                  "On NSS-only endpoints, when all clients support SecP384r1MLKEM1024, permit only TLS 1.3 with that "
                  "group.",
                  "Deploy to a canary first. Examine the handshake errors and the p99 latency. Then deploy to the "
                  "fleet.",
                  "Run the probe again. Record the negotiated group as evidence."],
        "snippets": {
            "nginx": "ssl_protocols TLSv1.3;\n"
                     "ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:secp384r1;   # needs nginx linked to OpenSSL >= 3.5",
            "apache": "SSLProtocol -all +TLSv1.3\n"
                      "SSLOpenSSLConfCmd Groups SecP384r1MLKEM1024:X25519MLKEM768:secp384r1",
            "haproxy": "# hybrid groups need an HAProxy build with ML-KEM support (e.g. AWS-LC packages) - check yours\n"
                       "global\n  ssl-default-bind-options ssl-min-ver TLSv1.3\n"
                       "  ssl-default-bind-curves SecP384r1MLKEM1024:X25519MLKEM768:secp384r1",
            "openssl": "# openssl.cnf (system-wide default for OpenSSL-linked services)\n"
                       "openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n[ssl_sect]\n"
                       "system_default = system_default_sect\n[system_default_sect]\nMinProtocol = TLSv1.3\n"
                       "Groups = SecP384r1MLKEM1024:X25519MLKEM768:secp384r1",
            "envoy": "common_tls_context:\n  tls_params:\n    tls_minimum_protocol_version: TLSv1_3\n"
                     "    ecdh_curves: [X25519MLKEM768, P-384]   # BoringSSL group names; check build for P-384+ML-KEM-1024",
            "traefik": "tls:\n  options:\n    default:\n      minVersion: VersionTLS13\n"
                       "      curvePreferences: [X25519MLKEM768, CurveP384]   # Go crypto/tls names",
            "caddy": "tls {\n  protocols tls1.3\n  curves x25519mlkem768 secp384r1\n}",
            "k8s": "# ingress-nginx ConfigMap\ndata:\n  ssl-protocols: \"TLSv1.3\"\n"
                   "  ssl-ecdh-curve: \"SecP384r1MLKEM1024:X25519MLKEM768:secp384r1\"",
            "java": "# JDK 27+ (JEP 527): X25519MLKEM768 is default; CNSA group must be listed explicitly\n"
                    "-Djdk.tls.namedGroups=SecP384r1MLKEM1024,X25519MLKEM768,secp384r1\n"
                    "# or per connection: sslParameters.setNamedGroups(new String[]{\"X25519MLKEM768\",\"secp384r1\"});",
            "go": "cfg := &tls.Config{\n  MinVersion: tls.VersionTLS13,\n"
                  "  // Go 1.24 added X25519MLKEM768; Go 1.26 adds SecP256r1MLKEM768 + SecP384r1MLKEM1024 (all default-on).\n"
                  "  // Leaving CurvePreferences nil keeps the defaults; set it only to pin the CNSA group first.\n"
                  "  CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.CurveP384},\n}",
            "python": "# Python's ssl uses the linked OpenSSL; with OpenSSL >= 3.5 configure groups in openssl.cnf\n"
                      "# (see 'openssl' snippet); Python 3.15+: ctx.set_groups('SecP384r1MLKEM1024:X25519MLKEM768')",
            "javascript": "tls.createServer({ minVersion: 'TLSv1.3',\n"
                          "  ecdhCurve: 'SecP384r1MLKEM1024:X25519MLKEM768:secp384r1', ...opts })  // Node built on OpenSSL >= 3.5",
            "rust": "// rustls + aws-lc-rs: X25519MLKEM768 is available; enable the `prefer-post-quantum` feature\n"
                    "// to prioritise it (check SecP384r1MLKEM1024 support in your rustls version)\n"
                    "let provider = rustls::crypto::aws_lc_rs::default_provider();",
            "yaml": "# Set the groups list in the service's TLS config to:\n"
                    "#   SecP384r1MLKEM1024, X25519MLKEM768, secp384r1",
        },
        "verify": ["openssl s_client -connect HOST:443 -tls1_3 -groups SecP384r1MLKEM1024 </dev/null 2>&1 "
                   "| grep -E 'Negotiated TLS1.3 group|Server Temp Key'",
                   "openssl s_client -connect HOST:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 "
                   "| grep -E 'Negotiated TLS1.3 group|Server Temp Key'",
                   "python3 scripts/pqc.py probe --targets HOST:443   # records negotiated groups per endpoint"],
        "acceptance": ["The probe shows that the endpoint negotiates SecP384r1MLKEM1024 (CNSA) or X25519MLKEM768 (NIST "
                       "profile).",
                       "After 7 days in production, the number of handshake failures shows no increase.",
                       "The classical-only fallback is documented and has an end date."],
        "rollback": ["Restore the previous groups line. The post-quantum groups are additive, so the fallback is "
                     "safe."],
        "refs": ["NSA PP-26-4956 action 2", "RFC 10024 hybrid ML-KEM TLS groups (X25519MLKEM768 0x11EC, "
                 "SecP256r1MLKEM768 0x11EB, SecP384r1MLKEM1024 0x11ED)", "OpenSSL 3.5 release notes"],
    },
    "tls-code": {
        "title": "Make application TLS settings PQ-capable (version and groups)",
        "action": 2,
        "why": "Hard-coded TLS versions, cipher lists or curve preferences in code override the library defaults. "
               "They can block post-quantum key exchange even after you upgrade the runtime.",
        "prereqs": ["Use a runtime that supports post-quantum algorithms (runtime-upgrade)."],
        "steps": ["Remove the hard-coded legacy protocol constants (TLSv1, TLSv1_1, and SSLv23 pinned to old "
                  "versions).",
                  "Use the library defaults and not an explicit curve list. If you must have a list, put the ML-KEM "
                  "hybrids first.",
                  "Put the TLS configuration in one module. Then a future algorithm change is one edit "
                  "(cryptographic agility).",
                  "Add an integration test that connects with -groups SecP384r1MLKEM1024 or X25519MLKEM768."],
        "snippets": {},  # filled from tls-config + legacy-tls at render time
        "verify": ["Run a unit test or an integration test that asserts the negotiated group (for example, Go "
                   "ConnectionState().CurveID).",
                   "python3 scripts/pqc.py scan . --only code  # finding disappears"],
        "acceptance": ["No legacy TLS constants remain in the code.", "A CI test asserts the negotiated group."],
        "rollback": ["Revert the commit. The defaults stay safe."],
        "refs": ["NSA PP-26-4956 action 2"],
    },
    "cloud-tls-policy": {
        "title": "Move managed load balancers / CDNs / gateways to PQ TLS policies",
        "action": 2,
        "why": "Managed TLS terminators negotiate the key exchange for you. Providers now publish TLS 1.3 policies "
               "with ML-KEM hybrids. The default policy is usually not one of them.",
        "prereqs": ["List the post-quantum policies of the provider (see the command below).",
                    "Confirm that the clients support TLS 1.3."],
        "steps": ["Behind a CDN, treat the connection as two legs. From the client to the edge, hybrid ML-KEM is on "
                  "by default at the major CDNs (as of 2026-12). These are Vercel, Cloudflare, Fastly, CloudFront, "
                  "Akamai, Google Cloud Load Balancing and Azure Front Door. From the edge to the origin, it is "
                  "usually not on. Cloudflare uses it only when the origin supports it, and the other CDNs vary. "
                  "Probe the public hostname to confirm the edge. Then probe the origin directly and correct that "
                  "leg.",
                  "List the available policies. Select the TLS 1.3 policy that includes ML-KEM.",
                  "Set this policy explicitly on each HTTPS or TLS listener, API gateway domain and CDN "
                  "distribution (in IaC).",
                  "Apply the policy to staging and probe it. Then apply it to production.",
                  "Add a policy-as-code guard that rejects policies without post-quantum key exchange (OPA, Conftest "
                  "or a custom tfsec rule)."],
        "snippets": {
            "aws": "aws elbv2 describe-ssl-policies --query \"SslPolicies[?contains(Name,'PQ')].Name\" --output table\n"
                   "# NSS / CNSA 2.0: ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07 (ML-KEM-1024 + P-384)\n"
                   "# General: ELBSecurityPolicy-TLS13-1-2-PQ-2025-09 / -1-3-PQ-2025-09 (hybrid ML-KEM groups)\n"
                   "resource \"aws_lb_listener\" \"https\" {\n  protocol   = \"HTTPS\"\n"
                   "  ssl_policy = \"ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07\"\n}\n"
                   "# CloudFront: viewer policies include hybrid PQ; prefer TLSv1.3_2025. API Gateway / Transfer: PQ policy",
            "gcp": "resource \"google_compute_ssl_policy\" \"pq\" {\n  name = \"tls13-modern\"\n"
                   "  min_tls_version = \"TLS_1_2\"\n  profile = \"MODERN\"\n}\n"
                   "# SSL policies have no PQ setting; PQ key exchange depends on the Google front end - confirm with the probe",
            "azure": "# Front Door: select the TLS key-exchange policy with hybrid PQ groups;\n"
                     "# App Service / Functions negotiate X25519MLKEM768 (platform-managed);\n"
                     "# Application Gateway: confirm ML-KEM support for your SKU, then probe",
        },
        "verify": ["python3 scripts/pqc.py probe --targets LB_DNS:443",
                   "aws elbv2 describe-listeners --load-balancer-arn ARN --query 'Listeners[].SslPolicy'"],
        "acceptance": ["Each listener that faces the internet uses a post-quantum policy, and the IaC and the probe "
                       "evidence show it.",
                       "Behind a CDN, the origin leg also negotiates ML-KEM (probe the origin directly)."],
        "rollback": ["Set the listener back to the previous policy. This causes no downtime."],
        "refs": ["Provider TLS policy documentation", "NSA PP-26-4956 action 2"],
    },
    "db-tls": {
        "title": "Database TLS: TLS 1.3, PQ groups, CNSA-strength server certificates",
        "action": 2,
        "why": "Database connections carry sensitive data with a long life. This data has a high value for an "
               "attacker who records traffic today and decrypts it later (harvest-now-decrypt-later).",
        "prereqs": ["For a self-managed database, use an engine version that links to OpenSSL 3.5 or later. For a "
                    "managed database, confirm that the provider has post-quantum support."],
        "steps": ["Require TLS for all client connections.",
                  "Set the minimum version to TLS 1.2, or to TLS 1.3 where the clients permit it. Where the engine "
                  "has a setting for groups, set post-quantum groups.",
                  "Rotate the CA of the managed database to an RSA-4096 or ECC-384 CA bundle now. Plan a move to "
                  "ML-DSA when the provider offers it.",
                  "Update the client trust bundles before you rotate the CA."],
        "snippets": {
            "aws": "resource \"aws_db_instance\" \"db\" {\n  ca_cert_identifier = \"rds-ca-ecc384-g1\"\n}",
            "postgres": "ssl = on\nssl_min_protocol_version = 'TLSv1.3'\n"
                        "ssl_groups = 'SecP384r1MLKEM1024:X25519MLKEM768:secp384r1'   # PostgreSQL 18+ (ssl_ecdh_curve before)",
            "mysql": "[mysqld]\nrequire_secure_transport = ON\ntls_version = TLSv1.3",
        },
        "verify": ["openssl s_client -starttls postgres -connect DB:5432 -groups X25519MLKEM768 </dev/null"],
        "acceptance": ["All database connections use TLS 1.2 or later. Where the engine supports it, the connection "
                       "negotiates a post-quantum group."],
        "rollback": ["Revert the parameter group or the configuration. Keep the old CA bundle in the trust store "
                     "during the rotation."],
        "refs": ["Provider DB TLS docs"],
    },
    "ssh-kex": {
        "title": "SSH: post-quantum key exchange first, remove SHA-1 / small-DH KEX",
        "action": 2,
        "why": "An attacker can record SSH sessions today and decrypt them later, unless the key exchange is "
               "post-quantum. OpenSSH 9.9 or later offers mlkem768x25519-sha256. It is the default from version "
               "10.0. Version 10.1 gives a warning when the key exchange is not post-quantum.",
        "prereqs": ["Use OpenSSH 9.9 or later on the servers and the clients, or a vendor SSH with ML-KEM key "
                    "exchange.",
                    "Make an inventory of the automation clients (CI, Ansible, SFTP partners) and their SSH "
                    "versions."],
        "steps": ["Upgrade OpenSSH (or the vendor SSH) on the bastions and the servers.",
                  "Set KexAlgorithms with the post-quantum algorithms first. Keep curve25519-sha256 only as a "
                  "fallback for the transition.",
                  "For NSS and CNSA, upstream OpenSSH does not have mlkem1024nistp384-sha384 (RFC 10042). RHEL and "
                  "AlmaLinux carry it as a downstream patch. Use an SSH implementation that offers it, or record "
                  "mlkem768x25519-sha256 as an interim POA&M item.",
                  "Enable logging of key exchanges that are not post-quantum (OpenSSH 10.6 sshd WarnWeakCrypto, on "
                  "by default). Use this log to find the clients that still need an upgrade.",
                  "Remove diffie-hellman-group1-sha1, group14-sha1 and group-exchange-sha1.",
                  "Reload sshd. Keep an existing session open while you test."],
        "snippets": {
            "ssh": "# /etc/ssh/sshd_config.d/50-pq.conf\n"
                   "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n"
                   "# CNSA 2.0 (implementations that support RFC 10042): KexAlgorithms mlkem1024nistp384-sha384",
        },
        "verify": ["ssh -Q kex | grep -Ei 'mlkem|sntrup'",
                   "ssh -vv HOST exit 2>&1 | grep 'kex: algorithm'",
                   "python3 scripts/pqc.py probe --ssh HOST:22"],
        "acceptance": ["With current clients, all servers negotiate an ML-KEM (or sntrup761) hybrid key exchange.",
                       "No server offers a SHA-1 or group1 key exchange."],
        "rollback": ["Remove the drop-in file. Reload sshd."],
        "refs": ["OpenSSH 9.9 / 10.0 / 10.1 / 10.6 release notes", "https://www.openssh.org/pq.html", "RFC 10042",
                 "RFC 9941 (sntrup761x25519-sha512)"],
    },
    "ipsec-ike": {
        "title": "IPsec/IKEv2: add ML-KEM as an additional key exchange (RFC 9370; ML-KEM-1024 for CNSA 2.0)",
        "action": 2,
        "why": "VPN tunnels carry bulk traffic. They are a primary target for an attacker who records traffic today "
               "and decrypts it later (harvest-now-decrypt-later). NSA lists IPsec explicitly.",
        "prereqs": ["Use strongSwan 6.0 or later, or vendor firmware with RFC 9370 and ML-KEM.",
                    "Confirm that the peer also supports them."],
        "steps": ["Upgrade the IKE daemon or the appliance firmware.",
                  "Add ke1_mlkem1024 (strongSwan) to the IKE and ESP proposals. Keep ecp384 as the initial key "
                  "exchange. IKE fragmentation does not apply to IKE_SA_INIT. Thus the ML-KEM exchange runs in "
                  "IKE_INTERMEDIATE (RFC 9242), where fragmentation applies. Keep IKE fragmentation on at the two "
                  "peers (RFC 7383, strongSwan fragmentation = yes, the default). Expect a slower setup on lossy "
                  "links, where larger messages span more packets.",
                  "Use aes256gcm16 with prfsha384 (CNSA).",
                  "Rekey the tunnel. Then confirm the additional key exchange in the SA list."],
        "snippets": {
            "strongswan": "connections { site-a { proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024\n"
                          "  children { net { esp_proposals = aes256gcm16-ecp384-ke1_mlkem1024 } } } }",
            "libreswan": "# Libreswan: check your release for ML-KEM additional key exchange support;\n"
                         "ike=aes_gcm256-sha2_384;dh20",
        },
        "verify": ["swanctl --list-sas | grep -i mlkem"],
        "acceptance": ["All tunnels show an additional key exchange with ML-KEM."],
        "rollback": ["Remove the ke1_ suffix. Reload the configuration."],
        "refs": ["RFC 9370", "RFC 9242", "RFC 7383", "RFC 9958 section 12", "NSA PP-26-4956"],
    },

    # ------------------------------------------------------------------ action 3 (PKI)
    "pki-ca": {
        "title": "Stand up a post-quantum CA hierarchy (ML-DSA roots of trust; ML-DSA-87 for CNSA 2.0)",
        "action": 3,
        "why": "Each certificate migration depends on a post-quantum root and a post-quantum issuing CA. Roots take "
               "the longest time to distribute into trust stores and devices. Verifiers must move first, because an "
               "attacker chooses which certificate to present. Thus a relying party that still trusts the classical "
               "root stays exposed, and the number of migrated services does not change this. The migration of a "
               "trust path is complete only when its relying parties no longer trust the classical root.",
        "prereqs": ["Use HSM firmware that supports ML-DSA-87 key generation and signing (confirm with the vendor).",
                    "Update the CP and the CPS so that they include ML-DSA.",
                    "Make an inventory of the relying parties and their support for post-quantum certificates.",
                    "List the relying parties that you cannot update (devices, partners, old clients). Record how "
                    "long each one keeps its trust anchors. These relying parties decide how long the classical "
                    "root stays trusted."],
        "steps": ["Design a separate ML-DSA-87 root and issuing CA, parallel to the classical hierarchy. Decide if "
                  "mixed relying parties need composite certificates or dual certificates. A composite protects "
                  "against a flaw in one of the two algorithms, but it does not complete the migration. Use "
                  "explicitly defined composite pairs (draft-ietf-lamps-pq-composite-sigs) with new component keys. "
                  "Never use an existing classical key as a component. Two related certificates (RFC 9763) work only "
                  "where relying parties enforce the use of the two together (RFC 9958 section 13.3).",
                  "Hold the key ceremony. Generate the root key in the HSM. Sign the root certificate. Publish the "
                  "CRL and OCSP.",
                  "Issue the subordinate CA. Update the profiles of ACME, cert-manager and the internal CA tooling.",
                  "Distribute the new root to the trust stores as an independent root (OS images, JVM cacerts, "
                  "containers, devices). A cross-certificate from the classical root only links the two "
                  "hierarchies. A chain through it still depends on the classical algorithm.",
                  "For devices that keep one trust anchor for decades, provision the post-quantum anchor before "
                  "they ship (ML-DSA, or LMS or XMSS for firmware). Compare their memory limits and handshake "
                  "limits with the ML-DSA sizes.",
                  "Outside NSS, a long-lived root that signs rarely can use SLH-DSA (FIPS 205) where relying parties "
                  "verify it. Its security depends only on hash functions and not on lattices. Its large signatures "
                  "(7,856 bytes or more) have little effect at a root. CNSA 2.0 roots stay ML-DSA-87.",
                  "Pilot ML-DSA leaf certificates on internal services whose clients support post-quantum "
                  "algorithms.",
                  "Keep the classical CA until all relying parties validate ML-DSA. Then remove the classical root "
                  "from their trust stores. Set a date for each relying party.",
                  "If you create or re-key a classical root or issuing CA during this time, use RSA-3072 or larger, "
                  "or P-384. This is the base size for roots in NSA PP-26-4956. Use RSA-2048 only where legacy "
                  "relying parties require it. These sizes meet the advisory, but they do not make the root "
                  "quantum-resistant."],
        "snippets": {
            "openssl": "openssl genpkey -algorithm ML-DSA-87 -out root.key      # use the HSM provider in production\n"
                       "openssl req -x509 -new -key root.key -days 7300 -subj '/CN=Example PQ Root CA' \\\n"
                       "  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \\\n"
                       "  -out root.crt\nopenssl x509 -in root.crt -noout -text | grep -A1 'Signature Algorithm'",
            "aws": "# AWS Private CA supports ML-DSA: KeyAlgorithm and SigningAlgorithm = ML_DSA_87 in ca.json\n"
                   "aws acm-pca create-certificate-authority --certificate-authority-configuration file://ca.json "
                   "--certificate-authority-type ROOT",
        },
        "verify": ["openssl x509 -in root.crt -noout -text | grep -E 'ML-DSA-87|Public Key Algorithm'",
                   "openssl verify -CAfile root.crt -untrusted issuing.crt leaf.crt"],
        "acceptance": ["The post-quantum root and the issuing CA operate in the HSM.",
                       "All managed trust stores contain the new root.",
                       "At least one production service uses an ML-DSA leaf certificate.",
                       "The work is complete when relying parties no longer trust the classical root, or each "
                       "exception has an owner and an end date."],
        "rollback": ["The classical hierarchy stays authoritative until the cutover. The post-quantum chain is "
                     "additive."],
        "refs": ["NSA PP-26-4956 action 3", "RFC 9881 (ML-DSA in X.509)", "FIPS 204", "RFC 9958 section 13",
                 "IAB post-quantum authentication workshop, Prague 2026-10 (IETF blog, 2026-11-12)"],
    },

    # ------------------------------------------------------------------ action 4 (certificates, signing)
    "cert-reissue": {
        "title": "Certificates: automate issuance and short lifetimes; ML-DSA where relying parties accept it",
        "action": 4,
        "why": "A quantum computer can break certificate keys of each classical size. NIST IR 8547 (final, "
               "2026-10-27) deprecates RSA, ECDSA and EdDSA after 2030 and disallows them after 2035. Thus a larger "
               "classical key is not a post-quantum step. Automation changes the result. With automated issuance "
               "and short lifetimes, a move to ML-DSA is a renewal and not a project."
               "\n\n"
               "No publicly trusted CA issues ML-DSA TLS certificates yet. CA/B Forum ballot SC-106 is a draft, and "
               "Chrome works toward Merkle Tree Certificates from 2027. Thus public certificates need agility now. "
               "A private PKI can move to ML-DSA where relying parties validate it.",
        "prereqs": ["Make a certificate inventory with the owners and the expiry dates. Use the certificate findings "
                    "of this report.",
                    "Set up automated issuance for each service (ACME, cert-manager or a CA API)."],
        "steps": ["Automate issuance and renewal for each listed certificate. Update the ACME clients and the TLS "
                  "stacks. Then a re-issue across the fleet is a routine job and not a project.",
                  "Shorten the lifetimes to 90 days or less. Then an algorithm change deploys with the normal "
                  "renewal.",
                  "For the public WebPKI, do not start a re-issue campaign only to change the classical key type or "
                  "size. Such a change adds no quantum resistance. Continue the automation work. Track CA support "
                  "and browser support for post-quantum certificates.",
                  "For a private PKI and internal mTLS, issue ML-DSA leaf certificates from the post-quantum CA "
                  "(pki-ca) where clients validate them. OpenSSL 3.5 or later validates them. Chrome 150 or later "
                  "accepts ML-DSA trust anchors in a private PKI.",
                  "For NSS (CNSA 2.0 profile), the CNSA 1.0 sizes are the NSS interim rule until ML-DSA-87 "
                  "certificates are accepted. These sizes are P-384, RSA-3072 or larger, and SHA-384. Move the P-256 "
                  "and Ed25519 certificates first, because NSA PP-26-4956 names them.",
                  "Before you move a service to ML-DSA certificates, measure the handshake. Each ML-DSA-65 "
                  "certificate adds approximately 5 KB (1,952-byte key, 3,309-byte signature). Test the middleboxes, "
                  "the embedded clients and DTLS (see legacy-tls).",
                  "Remove expired certificates and unused certificates from the repository."],
        "snippets": {
            "k8s": "apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  duration: 2160h      # 90 days\n"
                   "  renewBefore: 720h\n  privateKey:\n    rotationPolicy: Always\n"
                   "    # algorithm: ECDSA, size: 384 for NSS (CNSA 1.0); switch to the PQ issuer once clients "
                   "validate ML-DSA",
            "aws": "# ACM public certificates renew automatically; for NSS use the CNSA 1.0 curve\n"
                   "resource \"aws_acm_certificate\" \"c\" {\n  key_algorithm = \"EC_secp384r1\"\n}",
            "openssl": "# private PKI with ML-DSA-capable clients\n"
                       "openssl req -new -newkey ML-DSA-87 -nodes -keyout svc.key -out svc.csr\n"
                       "# NSS interim (CNSA 1.0)\n"
                       "openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -keyout svc.key -out svc.csr",
        },
        "verify": ["openssl x509 -in cert.pem -noout -text | grep -E 'Public Key Algorithm|NIST CURVE|Signature Algorithm|Not After'",
                   "python3 scripts/pqc.py scan . --only material"],
        "acceptance": ["Each listed certificate renews automatically and has a lifetime of 90 days or less.",
                       "The CA issues ML-DSA leaf certificates where relying parties validate them.",
                       "For NSS, no certificate below the CNSA 1.0 sizes (P-384 or RSA-3072) remains."],
        "rollback": ["Keep the previous certificate and key until you validate the new one. The renewal automation "
                     "issues the certificate again."],
        "refs": ["NSA PP-26-4956 action 4", "NIST IR 8547 (final, 2026-10-27)", "CNSA 1.0 parameters (NSS only)"],
    },
    "keystore-inventory": {
        "title": "Inventory opaque keystores (PKCS#12, JKS, PKCS#7)",
        "action": 1,
        "why": "Keystores hide their algorithms behind passwords. You must open them to know what to migrate.",
        "prereqs": ["Get access to the keystore passwords through the secrets manager. Never paste a password into a "
                    "ticket."],
        "steps": ["List the entries and the algorithms with the commands below.",
                  "Record the alias, the key algorithm and size, the signature algorithm, the expiry and the owner "
                  "in the CBOM.",
                  "If the keystore holds private keys and is in git, follow private-key-in-repo.",
                  "Annotate the finding with the result (pqc.py annotate)."],
        "snippets": {
            "java": "keytool -list -v -keystore store.jks | grep -E 'Alias|Signature algorithm|Subject Public Key|Valid'",
            "openssl": "openssl pkcs12 -in store.p12 -nokeys -info | openssl x509 -noout -text | "
                       "grep -E 'Public Key Algorithm|Signature Algorithm'\n"
                       "openssl pkcs7 -in bundle.p7b -print_certs -noout",
        },
        "verify": ["Confirm that the finding has an annotation with the algorithm details. If a quantum computer can "
                   "break the algorithm, confirm that a follow-up issue exists."],
        "acceptance": ["Each keystore has a recorded algorithm and a recorded owner."],
        "rollback": ["A rollback is not applicable, because the work is read-only."],
        "refs": ["NSA PP-26-4956 action 1"],
    },
    "private-key-in-repo": {
        "title": "Remove private keys from source control, rotate, and purge history",
        "action": 4,
        "why": "Each person with access to the repository, or to a leaked clone, holds the key. The key is "
               "compromised today, and the algorithm does not change that. The rotation is also the time to move to "
               "keys of CNSA strength.",
        "prereqs": ["Find where each key is in use. The finding evidence gives the certificate CN or the SSH "
                    "fingerprint."],
        "steps": ["Generate a replacement key in a KMS, an HSM or a secrets manager (P-384 now, ML-DSA-87 where "
                  "supported).",
                  "Issue the certificate again or rotate the SSH key. Then deploy it.",
                  "Revoke the old certificate, or remove the old public key from authorized_keys.",
                  "Delete the file. Purge it from the git history (coordinate a force-push).",
                  "Add secret scanning (pre-commit and CI) so that no key comes back into the repository.",
                  "For test fixtures, generate the keys at test time and do not commit them."],
        "snippets": {
            "git": "git filter-repo --invert-paths --path path/to/key.pem   # coordinate: rewrites history\n"
                   "# pre-commit: gitleaks protect --staged / trufflehog git file://. --since-commit HEAD",
        },
        "verify": ["git log --all -- path/to/key.pem  # empty after purge",
                   "python3 scripts/pqc.py scan . --only material"],
        "acceptance": ["No private key is in the repository or in its history.", "The old credentials are revoked.",
                       "CI enforces secret scanning."],
        "rollback": ["A rollback is not applicable. Treat the exposed key as compromised."],
        "refs": ["NSA PP-26-4956 action 4"],
    },
    "committed-ciphertext": {
        "title": "Committed secrets and ciphertext: rotate, then re-encrypt to post-quantum or symmetric recipients",
        "action": 5,
        "why": "Ciphertext in git is harvested by design. Each clone, each fork and each CI cache keeps it, with its "
               "history. An attacker who breaks a classical public key can open all data wrapped to that key. This "
               "applies to X25519 or PGP recipients in sops and age, Sealed Secrets RSA-OAEP, the GPG key files of "
               "git-crypt, and PGP or age messages. A new encryption does not remove the old copies, so you must "
               "change the secrets themselves.",
        "prereqs": ["List each secret in each file (names only) and its owner.",
                    "Use sops 3.12.0 or later and age 1.3.0 or later for post-quantum age recipients, or use a cloud "
                    "KMS key."],
        "steps": ["Rotate the underlying secrets (new passwords, tokens, keys). The old ciphertext stays in the "
                  "history.",
                  "For sops, set .sops.yaml to symmetric KMS keys (AWS or GCP KMS, Vault transit) or to post-quantum "
                  "age recipients (age1pq1...). Remove the X25519, PGP and RSA recipients. Then run sops updatekeys "
                  "on each file. One classical recipient is sufficient to expose the data key.",
                  "Sealed Secrets has no post-quantum mode (RSA-OAEP). Move these secrets to a KMS-backed secrets "
                  "manager that syncs into the cluster. As an alternative, record a POA&M with restricted repository "
                  "access.",
                  "git-crypt wraps its repository key with GPG and cannot rotate it in place. Migrate the files to "
                  "sops with KMS or post-quantum age recipients. Then rotate the secrets.",
                  "For age files and PGP files, encrypt them again to age -pq identities (age-keygen -pq, age 1.3.0 "
                  "or later), or delete them.",
                  "Until the rotation is complete, restrict who can read the repository, its forks and its CI "
                  "caches.",
                  "Add a CI check that fails when a commit adds a classical recipient (run pqc-audit again with "
                  "--fail-on)."],
        "snippets": {
            "sops": "# .sops.yaml - symmetric KMS (AES-256) or post-quantum age recipients only\n"
                    "creation_rules:\n  - path_regex: secrets/.*\\.yaml$\n"
                    "    kms: arn:aws:kms:us-east-1:111122223333:key/EXAMPLE\n"
                    "    # age: age1pq1...   (sops >= 3.12.0, age >= 1.3.0)\n"
                    "# then, per file:  sops updatekeys -y secrets/app.yaml",
            "age": "age-keygen -pq -o key.txt            # ML-KEM-768 + X25519 hybrid identity (age >= 1.3.0)\n"
                   "age -R recipients.txt -o file.age file   # recipients.txt holds age1pq1... lines",
            "k8s": "# Replace SealedSecret objects with secrets synced from a KMS-backed secrets manager,\n"
                   "# then rotate every value that was ever sealed in git.",
            "git": "# git-crypt: export the plaintext files, delete .git-crypt/ and .gitattributes filters,\n"
                   "# re-encrypt with sops (KMS / age PQ), rotate the secrets, then purge history if required",
        },
        "verify": ["python3 scripts/pqc.py scan .   # no SECRETS-* / CIPHERTEXT-* findings with classical recipients",
                   "grep -rn 'age1' .sops.yaml   # only age1pq1... recipients remain",
                   "sops --version   # >= 3.12.0 for post-quantum age recipients"],
        "acceptance": ["Each secret that was ever committed under a classical recipient is rotated.",
                       "No classical public-key recipient remains in .sops.yaml or in the encrypted files."],
        "rollback": ["Keep the old private keys offline until you confirm that each re-encrypted file decrypts."],
        "refs": ["age v1.3.0 release notes", "sops 3.12.0 changelog", "Sealed Secrets docs/developer/crypto.md",
                 "RFC 9980"],
    },
    "release-signing": {
        "title": "Release, artifact and OpenPGP keys: hardware custody now, ML-DSA / LMS signatures next",
        "action": 4,
        "why": "Signing keys authenticate everything that you ship. NSA PP-26-4956 moves authentication from 'later' "
               "to 'now'. It names Ed25519 and P-256, which are the defaults of minisign, signify, cosign and modern "
               "GnuPG. A stolen signing key is the larger risk in daily operation, so custody is the first step.",
        "prereqs": ["Record the owner and the storage location of each signing identity. Include PGP release keys, "
                    "minisign and signify keys, cosign keys, SSH commit-signing keys and code-signing certificates."],
        "steps": ["Move the private signing keys into hardware (an HSM, a cloud KMS or a hardware security key). "
                  "Keep none in the repository or in plaintext CI variables.",
                  "For long-lived artifacts (firmware, installers, OS images), use LMS, XMSS or ML-DSA-87 signatures "
                  "(see firmware-signing). During the transition, also sign with the classical key. Hash-based "
                  "signatures (LMS or XMSS, or SLH-DSA outside NSS) make the longest-lived artifacts independent of "
                  "lattices.",
                  "For OpenPGP, create RFC 9980 keys where verifiers support them (GnuPG 2.5.24 or later with "
                  "--allow-9980). Use ML-DSA-87+Ed448 for signing and ML-KEM-1024+X448 for encryption. Publish these "
                  "keys next to the classical key. Sign releases with both keys.",
                  "Sigstore and cosign have no generally available ML-DSA signing as of 2026-11. Keep the keys in a "
                  "KMS (cosign generate-key-pair --kms ...), or use keyless signing with transparency-log "
                  "monitoring. Track the post-quantum work of the project.",
                  "minisign and signify support only Ed25519. Plan a second, post-quantum signature for the same "
                  "artifacts.",
                  "Publish key fingerprints and rotations through a second channel. Verify rotation requests out of "
                  "band. Attackers will use post-quantum urgency as a pretext for phishing."],
        "snippets": {
            "openpgp": "gpg --show-keys --with-colons KEYS.asc | awk -F: '/^pub|^sub/{print $1, $4, $5}'   "
                       "# field 4 = algorithm id (1 RSA, 22/27 EdDSA, 30/31 ML-DSA, 35/36 ML-KEM)",
            "cosign": "cosign generate-key-pair --kms awskms:///alias/release-signing   # key stays in KMS",
            "minisign": "# minisign / signify: Ed25519 only - keep the secret key offline / in hardware and add a\n"
                        "# second PQ signature (e.g. OpenPGP RFC 9980 ML-DSA) for long-lived artifacts",
        },
        "verify": ["python3 scripts/pqc.py scan .   # PGP-KEY / SIGN-* findings show the algorithms in use",
                   "gpg --verify release.tar.gz.asc release.tar.gz"],
        "acceptance": ["Each signing key has an owner and is in hardware custody.",
                       "Long-lived artifacts carry a post-quantum signature (ML-DSA or LMS).",
                       "No private signing key is in the repository."],
        "rollback": ["Classical signatures continue while you sign with both keys. Verifiers fall back to them."],
        "refs": ["NSA PP-26-4956 action 4", "RFC 9980", "GnuPG 2.5.24 announcement", "OpenSSH 10.6 release notes",
                 "CNSA 2.0 (LMS/XMSS for firmware)"],
    },
    "firmware-signing": {
        "title": "Re-sign software and firmware with LMS/XMSS or ML-DSA (ML-DSA-87 for CNSA 2.0)",
        "action": 4,
        "why": "Signed firmware and boot chains stay in use for many years. CNSA 2.0 requires LMS or XMSS (SP 800-208) "
               "for firmware signing. It requires ML-DSA-87 for general code signing.",
        "prereqs": ["Confirm with the vendor that the device boot ROM or the bootloader can verify LMS or XMSS.",
                    "Use an HSM that supports stateful hash-based signatures and state management."],
        "steps": ["Select LMS (or XMSS) single-tree parameters with SHA-256/192 or SHAKE, as SP 800-208 and CNSA 2.0 "
                  "specify.",
                  "Generate the keys in the HSM. Enforce the state backup rules. Never use a one-time key more than "
                  "one time.",
                  "Run stateful signing on one signer for each key. Do not use load-balanced signers or replicated "
                  "signers. Never restore the key state from a backup, a VM snapshot or an HSM clone. A reused state "
                  "permits forgery. A key that must outlive its HSM needs a planned state handover. Short-lived keys "
                  "do not need a handover. Each key signs a batch of images, and then you retire it (RFC 9958 "
                  "section 8.2).",
                  "Size the tree for the number of signatures in the lifetime of the key. A tree of height H signs "
                  "2^H times. Signatures grow with H. For LMS with 32-byte hashes and W=8, a signature is 1,452 "
                  "bytes at H=10 and 1,772 bytes at H=20.",
                  "During the transition, where bootloaders verify both signatures, sign with the classical key and "
                  "with LMS.",
                  "Update the secure-boot root key or the key manifest in the next firmware release.",
                  "Write a runbook for release engineering. Include the signing ceremony, the state accounting and "
                  "the monitoring of remaining signatures."],
        "snippets": {},
        "verify": ["Confirm that the bootloader verifies the LMS-signed image on test hardware.",
                   "Reconcile the signature counter and the state records after each signing operation."],
        "acceptance": ["All new firmware releases have an LMS or XMSS signature.",
                       "Fielded devices have the updated root of trust."],
        "rollback": ["Keep the classical signature while you sign with both keys."],
        "refs": ["NIST SP 800-208", "CNSA 2.0", "NSA PP-26-4956 action 4", "RFC 8554 (LMS)",
                 "RFC 9958 sections 8.2 and 10.3"],
    },

    # ------------------------------------------------------------------ action 5 (products / code)
    "kex-code": {
        "title": "Replace classical key establishment in code with ML-KEM (ML-KEM-1024 for CNSA 2.0)",
        "action": 5,
        "why": "RSA key transport and (EC)DH key exchange in application code are exposed to "
               "harvest-now-decrypt-later. An attacker records the data today and decrypts it later with a quantum "
               "computer. Prefer a standard protocol (TLS 1.3 with post-quantum groups, HPKE with ML-KEM) to a "
               "custom use of a KEM.",
        "prereqs": ["Identify the type of protocol. For transport like TLS, use TLS. For message encryption, use "
                    "HPKE or CMS KEMRecipientInfo. For key wrapping, use a KMS.",
                    "Use a library that supports post-quantum algorithms (see the versions below).",
                    "The wire format has a version or an algorithm identifier."],
        "steps": ["First examine how the code uses keys. A KEM is not a direct replacement for Diffie-Hellman. One "
                  "KEM exchange is authenticated, which needs a round trip, or it is non-interactive. It is never "
                  "both (RFC 9958 section 9.1). Some code combines two static keys without a round trip. Examples "
                  "are crypto_box (NaCl, libsodium), Noise patterns with static-static DH, X3DH, HPKE Auth modes and "
                  "the static-DH methods of EDHOC. Such code needs one of three protocol changes. The first is a "
                  "round trip in which each side encapsulates to the key of the other side. The second is an "
                  "ephemeral KEM exchange that you sign with ML-DSA. The third is a KEM next to the static DH, as in "
                  "PQXDH and the hfs patterns of Noise. The third change gives post-quantum confidentiality, but "
                  "authentication stays classical. HPKE with ML-KEM has no Auth mode. Use Base mode. Sign the "
                  "message.",
                  "Add an algorithm identifier to the message format or the key format (cryptographic agility).",
                  "Compare the sizes with each limit on the path (stored-key columns, length fields, packets, device "
                  "memory). An ML-KEM-768 encapsulation key is 1,184 bytes and a ciphertext is 1,088 bytes. An "
                  "ML-KEM-1024 encapsulation key is 1,568 bytes and a ciphertext is 1,568 bytes. An X25519 public "
                  "key is 32 bytes. Widen the database columns first (pq-storage).",
                  "Generate ML-KEM-1024 key pairs. Publish the encapsulation keys in the places where you published "
                  "the RSA or EC public keys.",
                  "On the sender, encapsulate. Then derive the AES-256-GCM key with HKDF-SHA-384 over the shared "
                  "secret and all the data that the exchange must bind. That data is the ciphertext, the public key "
                  "of the recipient and the protocol context (session ID or transcript). A KEM alone gives no sender "
                  "authentication, no replay protection and no freshness. Several ciphertexts can carry the same "
                  "secret, so never use a ciphertext as an identifier (RFC 9958 sections 9.2.2 and 15.5).",
                  "On the receiver, decapsulate. Reject unknown algorithm identifiers. ML-KEM does not report a bad "
                  "ciphertext, because implicit rejection returns an unrelated secret. Thus a failure shows when the "
                  "derived key fails to authenticate. Treat that failure as a transport error. Start a new "
                  "encapsulation.",
                  "A hybrid is optional. For a hybrid, combine ECDH P-384 and ML-KEM-1024 with a standard combiner. "
                  "Standard combiners are the TLS 1.3 hybrid groups, X-Wing, draft-irtf-cfrg-hybrid-kems and RFC "
                  "9370 for IKEv2. Never use XOR or an ad hoc concatenation. A hybrid protects against a flaw in one "
                  "of its two halves, but not against a quantum attack on lattices. The algorithm identifier lets "
                  "you add a second post-quantum KEM later (HQC, after it becomes a standard).",
                  "Migrate the stored data that is encrypted under keys wrapped with RSA or ECDH (wrap the keys "
                  "again).",
                  "After all peers are upgraded, remove the classical path."],
        "snippets": {
            "go": "import \"crypto/mlkem\"   // Go 1.24+\n"
                  "dk, _ := mlkem.GenerateKey1024()\nek := dk.EncapsulationKey()          // send ek.Bytes() to peer\n"
                  "shared, ct := ek.Encapsulate()          // sender\nshared2, _ := dk.Decapsulate(ct)        // receiver",
            "java": "// JDK 24+ (JEP 496); note JDK 24 private-key encoding differs from JDK 25+ - prefer 25 LTS\n"
                    "KeyPairGenerator g = KeyPairGenerator.getInstance(\"ML-KEM\");\n"
                    "g.initialize(NamedParameterSpec.ML_KEM_1024);\nKeyPair kp = g.generateKeyPair();\n"
                    "KEM kem = KEM.getInstance(\"ML-KEM\");\nKEM.Encapsulated e = kem.newEncapsulator(kp.getPublic()).encapsulate();\n"
                    "SecretKey k = e.key(); byte[] ct = e.encapsulation();\n"
                    "SecretKey k2 = kem.newDecapsulator(kp.getPrivate()).decapsulate(ct);",
            "csharp": "// .NET 10 (check MLKem.IsSupported: depends on the platform crypto library)\n"
                      "using MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);\n"
                      "byte[] ek = kem.ExportEncapsulationKey();\n"
                      "using MLKem peer = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, ek);\n"
                      "peer.Encapsulate(out byte[] ct, out byte[] shared);\nbyte[] shared2 = kem.Decapsulate(ct);",
            "c": "/* OpenSSL >= 3.5 */\nEVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, \"ML-KEM-1024\");\n"
                 "EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);\n"
                 "EVP_PKEY_encapsulate_init(ctx, NULL);\nEVP_PKEY_encapsulate(ctx, ct, &ctlen, ss, &sslen);\n"
                 "/* receiver: EVP_PKEY_decapsulate_init + EVP_PKEY_decapsulate */",
            "python": "# pyca/cryptography >= 47 (needs an AWS-LC / BoringSSL backend build):\n"
                      "#   sk = MLKEM1024PrivateKey.generate(); ss, ct = sk.public_key().encapsulate(); sk.decapsulate(ct)\n"
                      "# or liboqs-python; use a FIPS 140-3 validated module where required\n"
                      "import oqs\nwith oqs.KeyEncapsulation('ML-KEM-1024') as rx:\n    pk = rx.generate_keypair()\n"
                      "    with oqs.KeyEncapsulation('ML-KEM-1024') as tx:\n        ct, ss = tx.encap_secret(pk)\n"
                      "    ss2 = rx.decap_secret(ct)",
            "javascript": "// Node.js builds with ML-KEM support (check your version's crypto docs)\n"
                          "const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-1024');\n"
                          "const { sharedKey, ciphertext } = crypto.encapsulate(publicKey);\n"
                          "const shared2 = crypto.decapsulate(privateKey, ciphertext);",
            "rust": "// aws-lc-rs\nuse aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024};\n"
                    "let dk = DecapsulationKey::generate(&ML_KEM_1024)?;\nlet ek = dk.encapsulation_key()?;\n"
                    "let (ct, ss) = ek.encapsulate()?;\nlet ss2 = dk.decapsulate(ct)?;",
            "swift": "// CryptoKit (iOS 26 / macOS 26)\nlet sk = try MLKEM1024.PrivateKey()\n"
                     "let r = try sk.publicKey.encapsulate()   // r.sharedSecret, r.encapsulated\n"
                     "let ss = try sk.decapsulate(r.encapsulated)",
        },
        "verify": ["Run a round-trip unit test (encapsulate, then decapsulate) and a known-answer test from the "
                   "library.",
                   "Run an interoperability test with a second implementation (for example, the OpenSSL 3.5 CLI).",
                   "python3 scripts/pqc.py scan . --only code  # classical finding gone, ML-KEM positive present"],
        "acceptance": ["All key exchange in this component uses ML-KEM-1024 (CNSA), or ML-KEM-768 or higher (NIST).",
                       "The wire format has an algorithm identifier. The classical path is removed, or its removal "
                       "has a date."],
        "rollback": ["Put the new algorithm behind a feature flag. Keep decrypt-only support for old ciphertexts."],
        "refs": ["FIPS 203", "RFC 9180 HPKE + ML-KEM drafts", "RFC 9958 sections 9 and 15.5",
                 "NSA PP-26-4956 action 5"],
    },
    "web-push": {
        "title": "Web Push: keep secrets out of push payloads; adopt HPKE with ML-KEM when browsers ship it",
        "action": 5,
        "why": "RFC 8291 encrypts each push payload with ECDH on P-256. This is a classical key exchange on a curve "
               "that NSA PP-26-4956 names. The ciphertext goes through the push service of the browser vendor (for "
               "example FCM, Mozilla autopush, Apple). The content key also depends on the 16-byte auth secret of "
               "the subscription (RFC 8291 section 3.3). The browser gives this secret only to the application "
               "server."
               "\n\n"
               "The push service, or anyone who records push traffic, cannot decrypt a payload if they break only "
               "ECDH. Thus Web Push alone is not a harvest-now-decrypt-later exposure (data that an attacker records "
               "today and decrypts later). The other protections of a payload are that auth secret and how little "
               "the payload carries. RFC 8292 VAPID keys are ES256. The application cannot change the algorithm "
               "alone, because browsers and push services must support a post-quantum scheme first. Thus the work "
               "that you can do now is defense in depth, which means less data in the payload.",
        "prereqs": ["List each field that each push payload carries. Classify each field as credentials, message "
                    "text or identifiers.",
                    "List the consumers of the payload: the web service worker, native apps and push relays."],
        "steps": ["Remove credentials from the payload. Send no access tokens and no session secrets through a push "
                  "service. The client uses the session or the token that it already holds.",
                  "Send a content-free push (a notification ID or a 'fetch now' signal). The client fetches the "
                  "content over TLS, where you control post-quantum key exchange.",
                  "If text must stay in the payload, keep it short and non-sensitive (no private message bodies).",
                  "Treat the auth secret of each subscription as a credential, because it keeps recorded payloads "
                  "unreadable. It arrives with the subscription over the TLS of your API (use hybrid ML-KEM there, "
                  "see tls-config). The application stores it with the subscription. Never log it. Never give it to "
                  "third parties.",
                  "Track draft-thomson-webpush-hpke (individual draft, July 2026). It replaces RFC 8291 with HPKE "
                  "and makes the MLKEM768-X25519 hybrid mandatory to implement. After browsers and push services "
                  "support it, add it behind a capability check. Keep RFC 8291 for older subscriptions.",
                  "VAPID supports only ES256. Keep the private key in a secrets manager or a KMS. Document a "
                  "rotation. With a forged VAPID token, an attacker can push to subscriptions that the attacker "
                  "already knows, but cannot read payloads."],
        "snippets": {},
        "verify": ["In a test environment, decrypt one captured push payload. Confirm that it carries no token and "
                   "no message text.",
                   "Run an end-to-end test. Confirm that the client still shows the notification after it fetches "
                   "the notification over TLS.",
                   "python3 scripts/pqc.py scan . --only code  # Web Push findings stay until HPKE push ships; the "
                   "payload review is the evidence for this workstream"],
        "acceptance": ["Push payloads contain no credentials.",
                       "Payloads carry only identifiers, or text that the product owner accepts as public within "
                       "its secrecy period.",
                       "A tracked item exists for the adoption of Web Push with HPKE and ML-KEM."],
        "rollback": ["Put the content-free payload behind a feature flag. For clients that cannot fetch, fall back "
                     "to the old payload."],
        "refs": ["RFC 8291", "RFC 8292", "draft-thomson-webpush-hpke-00", "draft-ietf-hpke-pq",
                 "NSA PP-26-4956 action 5"],
    },
    "sig-code": {
        "title": "Replace classical signatures in code with ML-DSA (ML-DSA-87 for CNSA 2.0)",
        "action": 5,
        "why": "After a cryptographically relevant quantum computer (CRQC) exists, an attacker can forge signatures "
               "(RSA, ECDSA, EdDSA). Long-lived signatures (documents, artifacts, licenses, firmware) and trust "
               "anchors have priority.",
        "prereqs": ["Use a library that supports post-quantum algorithms.",
                    "Make an inventory of the verifiers. Record who verifies these signatures and if they can "
                    "upgrade."],
        "steps": ["First decide if a signature is necessary. If the signer is also the only verifier (sessions, "
                  "cookies, internal state), use HMAC-SHA-256 or an AEAD (HMAC-SHA-384 for CNSA 2.0). These are "
                  "quantum-safe today, and they are small. Keep signatures where a third party must verify.",
                  "Compare the sizes with each limit on the path (records, headers, URLs, cookies, packets, device "
                  "memory). ML-DSA-44, ML-DSA-65 and ML-DSA-87 signatures are 2,420, 3,309 and 4,627 bytes. Their "
                  "public keys are 1,312, 1,952 and 2,592 bytes. An Ed25519 signature is 64 bytes and its public key "
                  "is 32 bytes.",
                  "Add algorithm identifiers and key IDs to the signed formats.",
                  "Where possible, generate the ML-DSA-87 keys in a KMS or an HSM (AWS KMS has ML_DSA_87, check "
                  "other providers).",
                  "Sign the full message (pure ML-DSA or SLH-DSA). If you hash the message first, a hash collision "
                  "becomes a forgery again (RFC 9958 section 10.4). This applies to HashML-DSA and to a hash that "
                  "you compute before the call to the signer. Use a pre-hash only where an HSM link or a message "
                  "size makes it necessary.",
                  "Sign with the classical algorithm and with ML-DSA while verifiers migrate. Verifiers accept "
                  "either signature and prefer ML-DSA.",
                  "Where verifiers require both signatures (a hybrid or a composite), generate new component keys. "
                  "Use an explicitly defined pair. If you use an existing RSA or ECDSA key as a component, an "
                  "attacker can remove the ML-DSA half. The attacker can then present the data as signed by the "
                  "classical key alone (RFC 9958 section 13.3.3).",
                  "FN-DSA signing (draft FIPS 206) leaks through side channels unless the platform has constant-time "
                  "64-bit floating point. Prefer ML-DSA on devices that are exposed to physical measurement.",
                  "BBS selective-disclosure credentials (bbs-2023) have no standardized post-quantum replacement "
                  "yet. A quantum computer can forge them, but the privacy of proofs already shown stays intact (RFC "
                  "9958 section 4). Keep credential lifetimes short, so that you can issue the credentials again "
                  "under a post-quantum scheme. Track the W3C work and the IETF CFRG work.",
                  "Change the verifiers so that they require ML-DSA. Then stop classical signing.",
                  "Sign the long-lived artifacts again."],
        "snippets": {
            "java": "// JDK 24+ (JEP 497)\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"ML-DSA\");\n"
                    "g.initialize(NamedParameterSpec.ML_DSA_87);\nKeyPair kp = g.generateKeyPair();\n"
                    "Signature s = Signature.getInstance(\"ML-DSA\");\ns.initSign(kp.getPrivate()); s.update(msg);\n"
                    "byte[] sig = s.sign();",
            "csharp": "// .NET 10 (check MLDsa.IsSupported)\nusing MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);\n"
                      "byte[] sig = key.SignData(msg);\nbool ok = key.VerifyData(msg, sig);",
            "go": "// Go 1.27+: crypto/mldsa\nsk, _ := mldsa.GenerateKey(mldsa.MLDSA87())\n"
                  "sig, _ := sk.Sign(nil, msg, nil)\nerr := mldsa.Verify(sk.PublicKey(), msg, sig, nil)\n"
                  "// older Go: github.com/cloudflare/circl/sign/mldsa/mldsa87 (GenerateKey / SignTo / Verify)",
            "c": "/* OpenSSL >= 3.5 */\nEVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, \"ML-DSA-87\");\n"
                 "EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);\n"
                 "EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, \"ML-DSA-87\", NULL);\n"
                 "EVP_PKEY_sign_message_init(c, alg, NULL);\nEVP_PKEY_sign(c, sig, &siglen, msg, msglen);",
            "python": "# pyca/cryptography >= 47 (AWS-LC / BoringSSL backend) also offers ML-DSA; or liboqs-python:\n"
                      "import oqs\nwith oqs.Signature('ML-DSA-87') as signer:\n"
                      "    pk = signer.generate_keypair(); sig = signer.sign(msg)\n"
                      "with oqs.Signature('ML-DSA-87') as v:\n    assert v.verify(msg, sig, pk)",
            "javascript": "// Node.js builds with ML-DSA support (check your version's crypto docs)\n"
                          "const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-87');\n"
                          "const sig = crypto.sign(null, msg, privateKey);\nconst ok = crypto.verify(null, msg, publicKey, sig);",
            "swift": "// CryptoKit (iOS 26 / macOS 26)\nlet sk = try MLDSA87.PrivateKey()\n"
                     "let sig = try sk.signature(for: msg)\nlet ok = sk.publicKey.isValidSignature(sig, for: msg)",
            "rust": "// RustCrypto `ml-dsa` crate or aws-lc-rs ML-DSA (check feature flags / stability)",
            "aws": "aws kms create-key --key-spec ML_DSA_87 --key-usage SIGN_VERIFY\n"
                   "aws kms sign --key-id KEY --message fileb://msg --message-type RAW --signing-algorithm ML_DSA_SHAKE_256",
            "openssl": "openssl genpkey -algorithm ML-DSA-87 -out k.pem\n"
                       "openssl pkeyutl -sign -inkey k.pem -rawin -in msg -out msg.sig",
        },
        "verify": ["Run unit tests for sign and verify. Verify the signatures with a second implementation (OpenSSL "
                   "CLI).",
                   "Confirm that the verifier rejects classical-only signatures after the cutover date."],
        "acceptance": ["Signing uses ML-DSA-87 (CNSA), or ML-DSA-65 or higher (NIST), or a MAC where no third party "
                       "verifies.",
                       "All verifiers are upgraded, and none accepts classical-only signatures after the cutover "
                       "date."],
        "rollback": ["During the period with both signatures, revert the verifiers. You do not need to sign again."],
        "refs": ["FIPS 204", "NSA PP-26-4956 action 5", "RFC 9958 sections 10 and 13",
                 "IAB post-quantum authentication workshop, Prague 2026-10 (IETF blog, 2026-11-12)"],
    },
    "jwt-signing": {
        "title": "JWT / JOSE: plan ML-DSA signing; protect JWE key agreement first",
        "action": 5,
        "why": "With a cryptographically relevant quantum computer (CRQC), an attacker can forge RS*, ES*, PS* and "
               "EdDSA tokens. An attacker can record JWE data with RSA-OAEP or ECDH-ES today and decrypt it later "
               "(harvest-now-decrypt-later). Thus JWE should move first.",
        "prereqs": ["Get the roadmap of the IdP or the authentication library for ML-DSA in JOSE (AKP key type, "
                    "ML-DSA-* alg values).",
                    "Automate the JWKS rotation."],
        "steps": ["If the issuer is also the only verifier (session tokens, service-internal state), change to HS256 "
                  "(HS384 for CNSA 2.0). Use a managed secret, such as a KMS HMAC key. As an alternative, change to "
                  "an opaque reference. These options are quantum-safe today and do not change the token size.",
                  "Shorten the token lifetimes. Automate the JWKS key rotation. This gives agility now at a low "
                  "cost.",
                  "Make the verifiers select keys by kid and alg from the JWKS (no hard-coded algorithms).",
                  "Before you pilot ML-DSA, measure the token size. An ML-DSA-65 signature alone is 3,309 bytes "
                  "(approximately 4.4 KB in base64url). That is more than a browser cookie holds (approximately 4 "
                  "KB). Thus it can be necessary to move tokens in cookies or URLs to headers or to server-side "
                  "references.",
                  "For JWE, when your library supports it, replace RSA-OAEP and ECDH-ES with a scheme based on "
                  "ML-KEM. As an alternative, move confidentiality to TLS with post-quantum groups.",
                  "Pilot ML-DSA-signed tokens for internal service-to-service authentication.",
                  "After relying parties verify ML-DSA, change the IdP signing to ML-DSA."],
        "snippets": {
            "javascript": "// verify with JWKS + allowed algorithm list, never a single pinned alg\n"
                          "jwtVerify(token, createRemoteJWKSet(new URL(jwksUrl)), { algorithms: ['ES384', /* 'ML-DSA-87' */] })",
        },
        "verify": ["In staging, confirm that a token from the IdP validates through the JWKS with the new alg."],
        "acceptance": ["JWE uses no classical-only key exchange.",
                       "Verifiers are algorithm-agile through the JWKS.",
                       "Tokens that only their issuer verifies use HMAC and not a classical signature."],
        "rollback": ["Keep the old key in the JWKS until all tokens signed with it expire."],
        "refs": ["IETF COSE/JOSE ML-DSA drafts", "NSA PP-26-4956 action 5",
                 "IAB post-quantum authentication workshop, Prague 2026-10 (IETF blog, 2026-11-12)"],
    },
    "kms": {
        "title": "Cloud KMS / HSM keys: move asymmetric keys to PQ key specs",
        "action": 5,
        "why": "Data encrypted with AES-256 is not at risk. The risk depends on how its data keys are wrapped. An "
               "attacker can harvest keys wrapped with RSA-OAEP, ECIES or asymmetric KMS wrapping now, and unwrap "
               "them later. This is not possible with symmetric (AES-256) envelope encryption. Asymmetric KMS "
               "signing keys are exposed to forgery.",
        "prereqs": ["Confirm that the provider supports ML-DSA and ML-KEM key specs in your regions.",
                    "List the consumers of each key (key policy, IAM grants, CloudTrail usage)."],
        "steps": ["Create a post-quantum key (for example, AWS KMS ML_DSA_87) next to the classical key.",
                  "Update the signers so that they use the new key. Update the verifiers so that they accept both "
                  "keys during the transition.",
                  "For RSA decrypt keys and wrap keys, move to symmetric AES-256 envelope encryption or to ML-KEM "
                  "key specs (AWS KMS ML_KEM_1024 with ENCAPSULATE_DECAPSULATE, GCP ml-kem-1024).",
                  "Schedule the deletion of the classical key after the transition window."],
        "snippets": {
            "aws": "resource \"aws_kms_key\" \"sign\" {\n  customer_master_key_spec = \"ML_DSA_87\"\n"
                   "  key_usage = \"SIGN_VERIFY\"\n}",
            "gcp": "# Cloud KMS: list PQ algorithms available in your location, then create a new key version\n"
                   "gcloud kms keys create sign-pq --keyring KR --location LOC --purpose asymmetric-signing "
                   "--default-algorithm pq-sign-ml-dsa-87",
            "azure": "# Key Vault / Managed HSM: confirm PQ key types for your SKU before planning",
        },
        "verify": ["aws kms describe-key --key-id KEY --query KeyMetadata.KeySpec"],
        "acceptance": ["No asymmetric classical KMS key is in use for new signatures or new key wrapping."],
        "rollback": ["Keep the classical key (disabled, not deleted) until the transition is complete."],
        "refs": ["Provider KMS documentation", "NSA PP-26-4956 action 5"],
    },
    "runtime-upgrade": {
        "title": "Upgrade runtimes / base images to PQ-capable versions",
        "action": 5,
        "why": "Most post-quantum support comes with the runtime. OpenSSL 3.5 has ML-KEM, ML-DSA and hybrid TLS "
               "groups. Go 1.24 has crypto/mlkem and X25519MLKEM768, Go 1.26 has SecP384r1MLKEM1024, and Go 1.27 has "
               "crypto/mldsa. JDK 24 and later have the ML-KEM and ML-DSA APIs, and JDK 27 has hybrid TLS. Other "
               "runtimes with support are .NET 10, Node.js 24.7 or later, and Python 3.15 (ssl groups).",
        "prereqs": ["Prepare a regression test suite.", "Prepare a catalog of the container base images."],
        "steps": ["Upgrade the runtime or the base image. Debian trixie, Alpine 3.22 or later and UBI 10 include "
                  "OpenSSL 3.5.",
                  "Build again and run the tests. If you run a validated module, examine the effects on FIPS mode.",
                  "Run openssl list -kem-algorithms | grep -i ml-kem to confirm the post-quantum capability.",
                  "Pin the minimum versions in CI. Make the build fail on older images."],
        "snippets": {
            "docker": "FROM debian:trixie-slim   # OpenSSL 3.5\n# or: FROM alpine:3.22 / registry.access.redhat.com/ubi10",
            "go": "go 1.26   // go.mod: SecP384r1MLKEM1024 TLS; 1.27 for crypto/mldsa",
            "java": "# JDK 25 LTS for ML-KEM / ML-DSA APIs; JDK 27+ for hybrid PQ TLS groups (JEP 527)",
        },
        "verify": ["openssl version && openssl list -kem-algorithms | grep -i mlkem",
                   "go version", "java -version"],
        "acceptance": ["All images and runtimes are at or above the minimum version that supports post-quantum "
                       "algorithms."],
        "rollback": ["Pin the previous image tag."],
        "refs": ["OpenSSL 3.5 release notes", "Go 1.24 / 1.26 / 1.27 release notes", "JEP 496 / 497 / 527"],
    },
    "pre-standard-pq": {
        "title": "Replace pre-standard PQ (Kyber / Dilithium / draft hybrids) with FIPS 203/204",
        "action": 5,
        "why": "Round-3 Kyber and Dilithium, and also X25519Kyber768Draft00, do not interoperate with the final "
               "standards. Clients and libraries now remove them.",
        "prereqs": ["Use a library version that implements the final ML-KEM and ML-DSA."],
        "steps": ["Upgrade liboqs, BouncyCastle or CIRCL to a version with ML-KEM and ML-DSA.",
                  "Rename the algorithms. Kyber1024 becomes ML-KEM-1024. Dilithium5 becomes ML-DSA-87.",
                  "In TLS, replace X25519Kyber768Draft00 (0x6399) with X25519MLKEM768 (0x11EC) or "
                  "SecP384r1MLKEM1024.",
                  "Generate the keys again, because the formats are different. Run the interoperability tests "
                  "again."],
        "snippets": {},
        "verify": ["python3 scripts/pqc.py scan .  # no pq-prestandard findings"],
        "acceptance": ["No pre-standard algorithm identifier remains."],
        "rollback": ["A rollback is not applicable. Clients and libraries withdraw the draft algorithms."],
        "refs": ["FIPS 203", "FIPS 204"],
    },
    "pq-param-upgrade": {
        "title": "Raise PQ parameters to CNSA 2.0 levels",
        "action": 5,
        "why": "ML-KEM-512, ML-KEM-768, ML-DSA-44, ML-DSA-65, SLH-DSA and X25519MLKEM768 are NIST post-quantum "
               "algorithms, but CNSA 2.0 does not include them.",
        "prereqs": ["Confirm that the peers support the higher parameter set."],
        "steps": ["Replace ML-KEM-512 and ML-KEM-768 with ML-KEM-1024.",
                  "Replace ML-DSA-44 and ML-DSA-65 with ML-DSA-87.",
                  "Replace SLH-DSA with ML-DSA-87 (general use), or with LMS or XMSS (firmware).",
                  "In TLS, put SecP384r1MLKEM1024 before X25519MLKEM768. Keep X25519MLKEM768 for public "
                  "interoperability."],
        "snippets": {},
        "verify": ["Run the scan and the probe again with --profile cnsa2."],
        "acceptance": ["The finding status becomes pq-safe under the cnsa2 profile."],
        "rollback": ["The lower parameter set stays acceptable to NIST while the peers upgrade."],
        "refs": ["CNSA 2.0 algorithm table"],
    },
    "hand-written-pq": {
        "title": "Replace hand-written ML-KEM / ML-DSA with a vetted library or KMS/HSM API",
        "action": 5,
        "why": "The code implements lattice arithmetic itself (NTT, Barrett or Montgomery reduction, compression, "
               "sampling) and does not call a vetted implementation. This code did not get the review, the "
               "constant-time checks and the known-answer tests that libraries get. KyberSlash (2024) showed that "
               "one secret-dependent division leaks the key. It affected several Kyber implementations, and the "
               "reference code was one of them."
               "\n\n"
               "The code also fixes the algorithm in application code. Thus, for a parameter change or a security "
               "fix, you must edit and deploy that code again. This defeats cryptographic agility. Participants at "
               "the IAB post-quantum authentication workshop warned that AI coding agents that implement primitives "
               "themselves undermine cryptographic agility.",
        "prereqs": ["Find who added the code and why (git log or git blame). List its callers, and the keys and the "
                    "data that it protects.",
                    "Select the replacement: the platform library, a FIPS 140-3 validated module where required, or "
                    "a KMS or HSM API (kms). Platform libraries are OpenSSL 3.5 or later, Go crypto/mlkem, JDK 24 "
                    "or later, .NET 10, aws-lc-rs and CryptoKit."],
        "steps": ["Replace the hand-written code. Do not patch it or tune it.",
                  "Route each caller through one small interface that takes an algorithm identifier (cryptographic "
                  "agility).",
                  "Implement that interface with the vetted library or with a KMS or HSM call. For CNSA 2.0, use "
                  "ML-KEM-1024 and ML-DSA-87. The kex-code (ML-KEM) and sig-code (ML-DSA) playbooks have snippets "
                  "for each language.",
                  "Examine the key formats and the wire formats. Libraries use different private key formats (a "
                  "64-byte seed or the expanded FIPS 203 or 204 key). Generate again the keys that the hand-written "
                  "code made, unless they round-trip.",
                  "Where an attacker can time the hand-written code, rotate the keys that this code generated or "
                  "used.",
                  "Delete the hand-written arithmetic (NTT, reduction, zetas tables, compression, sampling).",
                  "Tell the AI coding agents that work on this code to call the library and never to implement "
                  "primitives."],
        "snippets": {},
        "verify": ["python3 scripts/pqc.py scan . --only code  # no ANY-PQ-HANDWRITTEN findings",
                   "Confirm that the known-answer tests of the library (or NIST ACVP vectors) pass through the new "
                   "interface.",
                   "Confirm that keys, ciphertexts and signatures interoperate with a second implementation (for "
                   "example, the OpenSSL 3.5 CLI)."],
        "acceptance": ["No hand-written ML-KEM or ML-DSA arithmetic exists outside vendored, vetted libraries.",
                       "Each post-quantum operation goes through the vetted library, a KMS or an HSM, behind an "
                       "algorithm identifier."],
        "rollback": ["Keep the old code behind a flag, for decapsulate and verify only, until the stored data and "
                     "the peers move. Then delete it."],
        "refs": ["FIPS 203", "FIPS 204", "KyberSlash (Bernstein et al., 2024)", "NSA PP-26-4956 action 5",
                 "IAB post-quantum authentication workshop, Prague 2026-10 (IETF blog, 2026-11-12)"],
    },
    "pq-storage": {
        "title": "Widen storage sized for classical keys and signatures",
        "action": 5,
        "why": "Post-quantum public keys and signatures are tens of times larger than classical ones. An ML-DSA-65 "
               "public key is 1,952 bytes and its signature is 3,309 bytes. An Ed25519 public key is 32 bytes and "
               "its signature is 64 bytes. A database column or a fixed-size field declared for the classical size "
               "rejects the new value or silently truncates it. Thus the migration fails at the database and not in "
               "the cryptography code, and often first in production."
               "\n\n"
               "It is cheap to widen a column now and slow to widen it later. Large tables need online migrations, "
               "and each API, cache and device on the path has its own limit.",
        "prereqs": ["List each reader and each writer of the column (services, ETL, reports, backups, replicas). "
                    "Record the size of the table. Where the table is large, select an online migration."],
        "steps": ["Confirm what the column holds. The finding applies to an asymmetric public key or a signature. It "
                  "does not apply to a fingerprint, a key ID, an HMAC, a password hash or user text. If the finding "
                  "does not apply, annotate it as false_positive.",
                  "Size the column for the target algorithm in its encoding. For ML-DSA-65, a public key is 1,952 "
                  "bytes (2,604 base64 characters) and a signature is 3,309 bytes (4,412). For ML-DSA-87 (CNSA 2.0), "
                  "the sizes are 2,592 bytes (3,456) and 4,627 bytes (6,172). Hex encoding doubles the number of "
                  "bytes. Hybrid keys and composite keys add the classical part. SLH-DSA signatures are from 7,856 "
                  "to 49,856 bytes. Prefer an unbounded type (TEXT, bytea, BLOB, VARBINARY(MAX)). Store an algorithm "
                  "identifier next to the value.",
                  "Change the model and release the migration together. An ORM annotation alone does not alter an "
                  "existing table.",
                  "Widen large tables without downtime. PostgreSQL widens varchar, or changes it into text, without "
                  "a rewrite. On MySQL, use an online schema-change tool (gh-ost, pt-online-schema-change). In other "
                  "cases, use expand and contract. Add the wide column and backfill it. Move the reads and the "
                  "writes. Then drop the old column.",
                  "Follow the value along the full path. Examine API validators and form validators, and protobuf "
                  "or nanopb max_size. Examine caches and queues with item limits, log fields and audit fields, and "
                  "HSM object limits. Examine QR codes, NFC tags and other small transports.",
                  "Never hard-code key lengths, signature lengths or buffer lengths in application code. Get them "
                  "from the library for the algorithm in use."],
        "snippets": {
            "sql": "-- PostgreSQL: varchar -> text needs no table rewrite\n"
                   "ALTER TABLE devices ALTER COLUMN public_key TYPE text;\n"
                   "-- MySQL (large tables: gh-ost or pt-online-schema-change)\n"
                   "ALTER TABLE devices MODIFY public_key TEXT NOT NULL;\n"
                   "-- and the algorithm next to the value\n"
                   "ALTER TABLE devices ADD COLUMN public_key_alg varchar(64);",
            "liquibase": '<modifyDataType tableName="devices" columnName="public_key" newDataType="TEXT"/>',
            "rails": "change_column :devices, :public_key, :text, null: false\n"
                     "# change_column redefines the column: restate null: and default:",
            "django": "public_key = models.TextField()\n# then: python manage.py makemigrations && python manage.py migrate",
            "sqlalchemy": "# Alembic\nop.alter_column(\"devices\", \"public_key\", type_=sa.Text(),\n"
                          "                existing_type=sa.String(255), existing_nullable=False)",
            "prisma": "publicKey String @db.Text\n// then: npx prisma migrate dev --name widen_public_key",
            "laravel": "$table->text('public_key')->change();",
            "jpa": "@Column(name = \"public_key\", columnDefinition = \"text\")\nprivate String publicKey;\n"
                   "// plus the Flyway / Liquibase migration that widens the existing column",
            "efcore": "[MaxLength(8192)]\npublic string PublicKey { get; set; }\n"
                      "// then: dotnet ef migrations add WidenPublicKey",
            "nanopb": "bytes public_key = 1 [(nanopb).max_size = 2592];  // ML-DSA-87\n"
                      "// or leave max_size off: the field becomes a callback",
        },
        "verify": ["In staging, store a real ML-DSA-65 public key and signature through the application, in the "
                   "encoding of the column (ML-DSA-87 under CNSA 2.0). Read them back. Compare them byte for byte.",
                   "python3 scripts/pqc.py scan . --only code  # no ANY-PQ-STORAGE findings"],
        "acceptance": ["Each column and each field that holds a public key or a signature accepts the target size in "
                       "its encoding, or is unbounded.",
                       "Each key and each signature has an algorithm identifier next to it."],
        "rollback": ["A wider column is backward compatible. Keep the wider column. Roll back the application and "
                     "not the schema."],
        "refs": ["FIPS 204 (ML-DSA sizes)", "FIPS 205 (SLH-DSA sizes)", "NSA PP-26-4956 action 5",
                 "pqc101.com (2026-12-03): sizes and the checks that catch migrations out"],
    },
    "hd-wallet": {
        "title": "Protect extended keys and plan HD wallet derivation for post-quantum signatures",
        "action": 5,
        "why": "A BIP-32 wallet derives each key from one seed. A non-hardened child key is the parent key plus "
               "HMAC-SHA512(chain code, parent public key || index). The extended public key (xpub) holds the public "
               "key and the chain code. These two values are sufficient to compute that offset. An xpub holds the "
               "public key itself, not a hash of it."
               "\n\n"
               "If an attacker holds an xpub and breaks that one key with a quantum computer, the attacker has each "
               "non-hardened private key under it. This is also true for addresses that never spent. A leaked child "
               "private key does the same with no quantum computer. BIP-32 warns that an xpub and one non-hardened "
               "child private key give the parent private key."
               "\n\n"
               "An xpub is not on-chain and is not a receive address. It is at risk only where a copy exists. But "
               "xpubs are copied to watch-only servers, payment processors and backups and kept for years. Thus a "
               "copy that an attacker takes today is sufficient."
               "\n\n"
               "Hardened derivation and the seed stay secure, because they pass the parent private key through "
               "HMAC-SHA512. ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) define no public child derivation. Thus no "
               "standardized post-quantum equivalent exists for the derivation of new addresses from an xpub. "
               "Constructions exist only as research.",
        "prereqs": ["List each wallet and its derivation paths. List each system that stores or receives its "
                    "extended public keys and descriptors."],
        "steps": ["Start with an extended private key (xprv, tprv, ...) in the repository. Each key under it is "
                  "compromised today, and the algorithm does not change that. You cannot revoke a wallet key. Create "
                  "a new seed offline. Move the funds to it. Then delete the file. Purge it from the git history. "
                  "Add secret scanning. A testnet key is important only if its seed is also in use on mainnet.",
                  "Find each copy of each xpub and each descriptor. Look on watch-only servers and payment servers. "
                  "Look in databases, backups, logs, analytics and support tools. Look in PSBT files, third-party "
                  "APIs and block explorers.",
                  "Treat an xpub as confidential. Apply access control and encryption at rest, as for other key "
                  "material. Never put it in logs, URLs or source. Load it from a secrets manager.",
                  "Keep a hardened level between the seed and each exported xpub. This is the account level of "
                  "BIP-44, 49, 84 and 86: m/purpose'/coin'/account'. Never export a master key or a key above a "
                  "non-hardened step. Give each service or counterparty its own hardened account, so that one xpub "
                  "exposes one account.",
                  "Do not reuse addresses. An output that holds only a hash of the key (P2PKH, P2WPKH, P2WSH) "
                  "reveals the key when the owner spends it. A Taproot output, a reused address and an "
                  "account-model chain publish the key. The hash protects an address only while the xpub above it "
                  "stays private.",
                  "Shor's algorithm does not apply to a BIP-39 seed. A 12-word seed has 128 bits of entropy, which "
                  "is the level of AES-128 (NIST category 1). Grover's search is a threat to it only in an idealized "
                  "model. Where CNSA 2.0 applies, use 24 words (256 bits), because CNSA 2.0 requires AES-256 "
                  "strength.",
                  "Plan address generation that needs no public derivation. Let the signing device export batches "
                  "of addresses, which the servers then give out. Store the algorithm and the derivation scheme next "
                  "to each key, so that you can add a post-quantum scheme.",
                  "Follow the migration of the chain itself. Wallet signatures change only when the protocol "
                  "changes. For Bitcoin, BIP-360 is a draft and defines no post-quantum signature scheme. Keep the "
                  "seeds and the derivation records, because migration proposals and recovery proposals start from "
                  "them."],
        "snippets": {
            "wallet": "# Bitcoin Core: the descriptors a wallet holds, each key with its origin path\n"
                      "bitcoin-cli listdescriptors\n"
                      "# [d34db33f/84h/0h/0h]xpub.../0/*  -> the xpub sits below three hardened steps: an account key\n"
                      "# xpub.../84/0/0/*                 -> no hardened step: this xpub covers the whole wallet",
            "git": "git filter-repo --invert-paths --path path/to/wallet-file   # coordinate: rewrites history\n"
                   "# purging does not un-leak the key: move the funds to a new seed first",
        },
        "verify": ["python3 scripts/pqc.py scan . --only material  # no KEY-XPRV-IN-REPO; each KEY-XPUB left is triaged",
                   "Confirm that each exported xpub is a hardened account key, and that no two services share one."],
        "acceptance": ["No extended private key is in the repository or in its history. The funds of each key that "
                       "was there are moved.",
                       "Each copy of an xpub or a descriptor has an owner, access control and encryption at rest.",
                       "A written plan exists for address generation without public derivation."],
        "rollback": ["No rollback exists for a leaked extended key. The exposure stops only when you move the funds."],
        "refs": ["BIP-32", "BIP-39", "SLIP-132", "BIP-360 (draft)", "FIPS 204", "FIPS 205",
                 "IACR ePrint 2026/380 (lattice HD wallets; research)", "NSA PP-26-4956 action 5"],
    },
    "weak-hash": {
        "title": "Replace MD5 / SHA-1 (and SHA-256 under CNSA 2.0) in security uses",
        "action": 5,
        "why": "Collision attacks on MD5 and SHA-1 work today. CNSA 2.0 requires SHA-384 or SHA-512.",
        "prereqs": ["Classify each use as security or non-security. Security uses are signatures, MACs and the "
                    "integrity of untrusted input. Non-security uses are cache keys, ETags and deduplication. Triage "
                    "the non-security uses as accepted."],
        "steps": ["For security uses, change to SHA-384 or SHA-512 (or SHA3-384 or SHA3-512). For an HMAC, use "
                  "HMAC-SHA-384.",
                  "For passwords, use a password hash (Argon2id, scrypt or PBKDF2-SHA-512) and not a bare digest.",
                  "Store an algorithm identifier next to each stored digest, for the migration.",
                  "For non-security uses, annotate them as accepted (pqc.py annotate ... --triage accepted_risk)."],
        "snippets": {
            "python": "hashlib.sha384(data).hexdigest()",
            "go": "sum := sha512.Sum384(data)",
            "java": "MessageDigest.getInstance(\"SHA-384\")",
            "javascript": "crypto.createHash('sha384').update(data).digest('hex')",
            "csharp": "SHA384.HashData(data)",
        },
        "verify": ["Update the unit tests. Confirm that the scan shows no MD5 or SHA-1 in security paths."],
        "acceptance": ["No MD5 or SHA-1 is in security-relevant code."],
        "rollback": ["Compute both digests during the migration of stored digests."],
        "refs": ["NIST SP 800-131A", "CNSA 2.0"],
    },
    "weak-cipher": {
        "title": "Replace weak/legacy symmetric ciphers with AES-256-GCM",
        "action": 5,
        "why": "DES, 3DES, RC4, Blowfish and ECB mode are weak today. CNSA 2.0 requires AES-256.",
        "prereqs": ["Make an inventory of the data that is encrypted under the old cipher."],
        "steps": ["Use AES-256-GCM with unique 96-bit nonces. Where nonce reuse is a risk, use AES-256-GCM-SIV.",
                  "Give the ciphertext formats a version. Encrypt the stored data again, either on access or in a "
                  "backfill job.",
                  "Remove the legacy suites from the TLS and SSH cipher lists."],
        "snippets": {
            "python": "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
                      "key = AESGCM.generate_key(bit_length=256)",
            "go": "block, _ := aes.NewCipher(key32) // 32-byte key\naead, _ := cipher.NewGCM(block)",
            "java": "Cipher.getInstance(\"AES/GCM/NoPadding\")  // 256-bit key",
            "ssh": "Ciphers aes256-gcm@openssh.com,aes256-ctr",
        },
        "verify": ["Confirm that the scan shows no weak-cipher findings."],
        "acceptance": ["All new encryption uses AES-256."],
        "rollback": ["Keep decrypt-only support for legacy ciphertexts until you encrypt them again."],
        "refs": ["CNSA 2.0", "NIST SP 800-131A"],
    },
    "ssh-hostkeys": {
        "title": "SSH host keys: remove DSA/small RSA, add ML-DSA host keys (OpenSSH 10.6+)",
        "action": 5,
        "why": "Host-key signatures are exposed to forgery, not to harvest-now-decrypt-later (data that an attacker "
               "records today and decrypts later). Thus this work comes after the key exchange work. OpenSSH 10.6 "
               "(2026-10-06) enables ssh-mldsa44-ed25519 composite keys. These keys were experimental in 10.4 under "
               "@openssh.com names, so generate those keys again. Version 10.6p2 also accepts ssh-mldsa44-ed25519 "
               "as a signature algorithm for an SSH CA."
               "\n\n"
               "ML-DSA-44 is a NIST post-quantum algorithm, but CNSA 2.0 requires ML-DSA-87. NSA PP-26-4956 names "
               "Ed25519 and nistp256 host keys.",
        "prereqs": ["Make an inventory of the host keys, and of the use of known_hosts and the SSH CA.",
                    "Use OpenSSH 10.6 or later on the servers, and on the clients that must verify ML-DSA host "
                    "keys."],
        "steps": ["Remove ssh-dss host keys and RSA host keys smaller than 3072 bits.",
                  "Where servers run OpenSSH 10.6 or later, generate an ssh-mldsa44-ed25519 host key. List it first. "
                  "Keep a classical host key for older clients.",
                  "As the classical fallback for older peers, use ecdsa-sha2-nistp384 (or RSA-3072 or larger with "
                  "rsa-sha2-512), and not ssh-ed25519 or nistp256. This fallback is not quantum-resistant, but NSA "
                  "PP-26-4956 does not name it.",
                  "Adopt short-lived SSH certificates, so that you change host-key algorithms centrally. From "
                  "10.6p2, the SSH CA itself can sign with ssh-mldsa44-ed25519.",
                  "For NSS, record ML-DSA-44 as interim (POA&M) until an ML-DSA-87 SSH profile is available."],
        "snippets": {
            "ssh": "# OpenSSH >= 10.6\nssh-keygen -t mldsa44-ed25519 -N '' -f /etc/ssh/ssh_host_mldsa44_ed25519_key\n"
                   "HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key\n"
                   "HostKey /etc/ssh/ssh_host_ecdsa_key        # ssh-keygen -t ecdsa -b 384 for older clients\n"
                   "HostKeyAlgorithms ssh-mldsa44-ed25519,ecdsa-sha2-nistp384,rsa-sha2-512",
        },
        "verify": ["ssh -Q key | grep -i mldsa",
                   "ssh -vv HOST exit 2>&1 | grep -i 'Server host key'",
                   "python3 scripts/pqc.py probe --ssh HOST:22"],
        "acceptance": ["No DSA host key and no RSA host key smaller than 3072 bits remains.",
                       "Each server on OpenSSH 10.6 or later offers an ML-DSA host key.",
                       "The SSH CA distributes the host keys."],
        "rollback": ["Keep the previous host key in the configuration until clients trust the new one."],
        "refs": ["OpenSSH 10.4 / 10.6 / 10.6p2 release notes", "CNSA 2.0", "NSA PP-26-4956"],
    },
    "ssh-keys": {
        "title": "SSH user keys: rotate weak keys, move to ML-DSA keys and an SSH CA",
        "action": 5,
        "why": "User-key signatures are exposed to forgery. DSA keys and small RSA keys are weak today, and NSA "
               "PP-26-4956 names Ed25519 and P-256. OpenSSH 10.6 supports ssh-mldsa44-ed25519 user keys.",
        "prereqs": ["Make an inventory of authorized_keys.",
                    "Record the OpenSSH version of each server that each key logs in to."],
        "steps": ["Revoke ssh-dss keys and RSA keys smaller than 3072 bits.",
                  "Where each target server runs OpenSSH 10.6 or later, issue ssh-mldsa44-ed25519 keys "
                  "(ssh-keygen -t mldsa44-ed25519).",
                  "On other servers, use ecdsa-sha2-nistp384 keys. This is a fallback that the advisory does not "
                  "name, and it is not a post-quantum step. Hardware-backed sk- keys (FIDO2) stop key theft today, "
                  "but they use Ed25519 or P-256. Use them together with short-lived certificates. Plan the change "
                  "to post-quantum keys.",
                  "Move to short-lived SSH certificates from a central SSH CA.",
                  "For commit-signing keys (git gpg.format=ssh), rotate them in the same way. Update "
                  "allowed_signers."],
        "snippets": {"ssh": "ssh-keygen -t mldsa44-ed25519 -C user@host     # OpenSSH >= 10.6\n"
                            "ssh-keygen -t ecdsa -b 384 -C user@host       # older servers"},
        "verify": ["ssh-keygen -lf ~/.ssh/authorized_keys"],
        "acceptance": ["No DSA user key and no RSA user key smaller than 3072 bits remains.",
                       "ML-DSA keys are in use wherever the servers support them."],
        "rollback": ["Keep the old key in authorized_keys until you confirm the new one. Then remove the old key."],
        "refs": ["OpenSSH 10.6 release notes", "NSA PP-26-4956"],
    },

    # ------------------------------------------------------------------ inventory / assets (actions 1, 6)
    "inventory": {
        "title": "Confirm and record cryptographic usage",
        "action": 1,
        "why": "The presence of a library, or an ambiguous match, needs confirmation before you can plan the work.",
        "prereqs": [],
        "steps": ["Read the code at each location. Decide if it is security-relevant.",
                  "Annotate each item as confirmed (and classify it again), false_positive or test_only.",
                  "Record the owner and the data classification in .pqc/context.json."],
        "snippets": {},
        "verify": ["pqc.py annotate --finding ID --triage ..."],
        "acceptance": ["No inventory item without triage remains."],
        "rollback": ["A rollback is not applicable."],
        "refs": ["NSA PP-26-4956 action 1"],
    },
    "asset-vendor": {
        "title": "Vendor-dependent assets: obtain PQ roadmap, CBOM and upgrade path",
        "action": 5,
        "why": "Appliances, HSMs, SaaS and embedded devices get post-quantum support only through vendor releases. "
               "From 2027-01-01, new NSS acquisitions must comply with CNSA 2.0.",
        "prereqs": ["Record the asset owner, the contract dates and the renewal dates."],
        "steps": ["Ask the vendor these questions in writing, and ask for dates. Which FIPS algorithms and parameter "
                  "sets (ML-KEM-768, ML-KEM-1024, ML-DSA-65, ML-DSA-87, SLH-DSA, LMS, XMSS) does the asset have, and "
                  "on which interfaces? Are they enabled by default or only supported? What is the roadmap for "
                  "ML-KEM, ML-DSA, SLH-DSA and HQC? Can a software update or a firmware update change the "
                  "algorithms, without a hardware refresh? What is the FIPS 140-3 status of the post-quantum module? "
                  "Ask also for a CBOM.",
                  "If the vendor says 'quantum-proof' or 'quantum-safe' without a named algorithm and parameter set, "
                  "treat that as no answer. Do not accept QKD as a substitute for post-quantum cryptography (NSA "
                  "does not recommend QKD for NSS).",
                  "Ask for the full lead time, not only the patch date. The lead time includes replacement hardware, "
                  "integration, testing and recertification (FIPS 140-3). Replacement hardware with post-quantum "
                  "support can be TPMs, secure elements, smart cards and their readers. It can also be CPUs with "
                  "post-quantum acceleration. Migration time is usually years (RFC 9958 section 7). Record it as "
                  "upgradeability (assets.csv, or the component in context.json), so that the score includes it.",
                  "Add the contract clause to renewals and to new procurement (CNSA 2.0, FIPS 203-205).",
                  "Schedule the firmware upgrades into maintenance windows when the vendor publishes releases.",
                  "If the vendor gives no roadmap before the deadline, plan a replacement or move to "
                  "asset-isolate."],
        "snippets": {"procurement": "Contract clause: 'Product shall support CNSA 2.0 algorithms (ML-KEM-1024, "
                                    "ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512) for all cryptographic functions by "
                                    "<date>, enabled by default, provide a CBOM naming each algorithm and parameter "
                                    "set, allow algorithm changes by software or firmware update without hardware "
                                    "replacement, give notice before any cryptographic change, and disable non-CNSA "
                                    "algorithms by configuration.'"},
        "verify": ["Confirm that you have the vendor CBOM.",
                   "After the firmware upgrade, get probe evidence or configuration evidence. It must show that the "
                   "algorithm is enabled, not only supported."],
        "acceptance": ["Each vendor asset has a dated post-quantum roadmap or a replacement decision."],
        "rollback": ["A rollback is not applicable."],
        "refs": ["NSA PP-26-4956 actions 5-6", "CNSA 2.0 acquisition timeline", "RFC 9958 section 7"],
    },
    "asset-isolate": {
        "title": "Isolate and monitor systems that cannot be upgraded (POA&M)",
        "action": 6,
        "why": "Some systems cannot move to post-quantum cryptography yet. Isolate these systems, monitor their live "
               "traffic for weak cryptography, and track them in a POA&M.",
        "prereqs": ["Record the asset owner, the data flows and the dependencies."],
        "steps": ["Segment the asset. Restrict who can reach it.",
                  "Tunnel its traffic through a path with post-quantum protection (a post-quantum VPN, or a TLS "
                  "proxy with ML-KEM).",
                  "Monitor the asset. Alert on classical-only handshakes from the asset or to the asset (Zeek or "
                  "Suricata TLS and SSH logs).",
                  "Record a POA&M entry: the risk, the compensating controls, the owner, the replacement date and "
                  "the budget.",
                  "Review the entry each quarter. At end of life, replace the asset with CNSA 2.0 equipment."],
        "snippets": {"zeek": "# zeek: ssl.log 'curve' / ssh.log 'kex_alg' fields - alert when not ML-KEM based"},
        "verify": ["Review the network ACLs.", "Test the monitoring alert.",
                   "Confirm that the POA&M entry is approved."],
        "acceptance": ["The compensating controls are in place and documented, with an end date."],
        "rollback": ["A rollback is not applicable."],
        "refs": ["NSA PP-26-4956 action 6"],
    },
}


SHORT = {
    "legacy-tls": "Turn off legacy TLS", "tls-config": "Hybrid ML-KEM on TLS endpoints",
    "tls-code": "PQ-ready TLS settings in code", "cloud-tls-policy": "Cloud PQ TLS policies",
    "db-tls": "Database TLS", "ssh-kex": "SSH PQ key exchange", "ipsec-ike": "IPsec / IKE ML-KEM",
    "pki-ca": "PQ CA / roots of trust", "cert-reissue": "Certificate automation",
    "keystore-inventory": "Inventory keystores", "private-key-in-repo": "Private keys out of git",
    "firmware-signing": "LMS/XMSS firmware signing", "kex-code": "ML-KEM in application code", "web-push": "Web Push payloads",
    "sig-code": "ML-DSA in application code", "jwt-signing": "JWT / JOSE algorithms",
    "kms": "KMS / HSM PQ keys", "runtime-upgrade": "PQ-capable runtimes & images",
    "pre-standard-pq": "Replace draft PQ (Kyber...)", "pq-param-upgrade": "Raise PQ parameters to CNSA",
    "hand-written-pq": "Hand-written PQ to a vetted library", "pq-storage": "Widen key/signature storage",
    "hd-wallet": "HD wallet extended keys",
    "weak-hash": "Replace weak hashes", "weak-cipher": "Replace weak ciphers", "ssh-hostkeys": "SSH host keys",
    "ssh-keys": "SSH user keys", "inventory": "Confirm inventory items", "asset-vendor": "Vendor PQ roadmaps",
    "asset-isolate": "Isolate & monitor (POA&M)", "committed-ciphertext": "Secrets & ciphertext in git",
    "release-signing": "Release & OpenPGP signing keys",
}


def get(key: str) -> Dict[str, Any]:
    pb = PLAYBOOKS.get(key or "")
    if pb is None:
        key, pb = "inventory", PLAYBOOKS["inventory"]
    pb = dict(pb, short=SHORT.get(key, pb["title"]))
    if key == "tls-code" and not pb["snippets"]:
        merged: Dict[str, str] = {}
        for k in ("go", "java", "python", "javascript", "csharp", "rust"):
            parts = [PLAYBOOKS[s]["snippets"].get(k) for s in ("legacy-tls", "tls-config")]
            merged[k] = "\n".join(p for p in parts if p)
        pb = dict(pb, snippets=merged)
    return pb


def to_markdown(keys: Optional[List[str]] = None) -> str:
    """Render the named playbooks, or all of them (used to generate references/remediation-playbooks.md)."""
    lines = ["# Remediation playbooks", "", f"> {VERIFY_NOTE}", ""]
    for key in keys or list(PLAYBOOKS):
        pb = get(key)
        lines += [f"## `{key}` - {pb['title']}", "", f"NSA action {pb['action']}. {pb['why']}", ""]
        for name, items in (("Prerequisites", pb["prereqs"]), ("Steps", pb["steps"]),
                            ("Verification", pb["verify"]), ("Acceptance", pb["acceptance"]),
                            ("Rollback", pb["rollback"])):
            if items:
                lines.append(f"**{name}**")
                lines += [(f"{i}. {s}" if name == "Steps" else f"- {s}") for i, s in enumerate(items, 1)]
                lines.append("")
        for plat, code in pb["snippets"].items():
            lines += [f"<details><summary>{plat}</summary>", "", "```", code, "```", "</details>", ""]
        if pb.get("refs"):
            lines += ["References: " + "; ".join(pb["refs"]), ""]
    return "\n".join(lines)
