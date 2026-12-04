"""Remediation playbooks: exact steps, per-platform snippets, verification, acceptance, rollback.

Keys match Finding.remediation. Snippet keys match Finding.language (code) or the platform token
of config rule ids (CFG-NGINX-* -> "nginx"). Library/API details move fast: every snippet is marked
"verify against current docs" in rendered plans, and the agent should confirm versions before advising.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

VERIFY_NOTE = ("Snippets reflect vendor docs as of 2026-12; confirm API names and minimum versions "
               "against current documentation before applying.")

CNSA_KEM = "ML-KEM-1024"
CNSA_SIG = "ML-DSA-87"

PLAYBOOKS: Dict[str, Dict[str, Any]] = {
    # ------------------------------------------------------------------ action 2 (TLS / transport)
    "legacy-tls": {
        "title": "Disable SSLv3 / TLS 1.0 / TLS 1.1 and enable TLS 1.3",
        "action": 2,
        "why": "Legacy protocol versions are exploitable today and cannot negotiate post-quantum key exchange. "
               "TLS 1.3 is the prerequisite for ML-KEM hybrid groups.",
        "prereqs": ["Identify clients that still negotiate TLS < 1.2 (access logs / LB metrics) and notify owners",
                    "Confirm the TLS library is OpenSSL >= 3.5, BoringSSL/AWS-LC current, Go >= 1.24 or JDK >= 21"],
        "steps": ["Set the minimum protocol to TLS 1.2 (TLS 1.3 only where every client supports it)",
                  "Enable TLS 1.3 explicitly where it is opt-in",
                  "DTLS endpoints: move to DTLS 1.3 before adding post-quantum key shares or certificates. Under "
                  "packet loss, DTLS 1.2 handshakes with large post-quantum flights stall far more often (simulation "
                  "presented at the IAB workshop, 2026)",
                  "Remove CBC/RC4/3DES cipher suites from TLS 1.2 lists (keep ECDHE+AES-256-GCM)",
                  "Reload the service; watch handshake failure metrics for 24-48 h",
                  "Then apply the tls-config workstream to add PQ hybrid groups"],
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
        "acceptance": ["No endpoint accepts SSLv3/TLS1.0/TLS1.1 (probe evidence attached)",
                       "TLS 1.3 negotiated by default with current clients"],
        "rollback": ["Revert the protocol directive; legacy clients get a documented exception with an owner and end date"],
        "refs": ["NIST SP 800-52r2", "NSA PP-26-4956 action 2"],
    },
    "tls-config": {
        "title": "Enable hybrid ML-KEM key exchange on TLS 1.3 endpoints",
        "action": 2,
        "why": "TLS key exchange is the main harvest-now-decrypt-later exposure, and NSA PP-26-4956 also names "
               "the curves classical key exchange relies on (X25519, P-256). It asks for TLS 1.3 with PQ or hybrid "
               "groups per RFC 10024; the CNSA 2.0 group is SecP384r1MLKEM1024. X25519MLKEM768 has the widest "
               "client support, so turn it on now everywhere and add the CNSA group for NSS - do not wait for one "
               "to start the other. A classical + ML-KEM hybrid guards against a flaw in either half, not against a "
               "quantum break of lattices (the classical half falls too); TLS negotiates groups by name, so a "
               "cross-family group (ML-KEM + HQC) can be added by configuration once one is standardized.",
        "prereqs": ["TLS stack with ML-KEM groups: OpenSSL >= 3.5, BoringSSL/AWS-LC current, Go >= 1.24, "
                    "Go >= 1.26 for SecP384r1MLKEM1024, JDK >= 27 (JEP 527) for hybrid TLS groups, rustls with aws-lc-rs",
                    "TLS 1.3 enabled (see legacy-tls)",
                    "Load balancers / middleboxes tested with larger ClientHello (~1.2-1.6 KB key shares)"],
        "steps": ["Upgrade the TLS library or base image to a PQ-capable version (runtime-upgrade)",
                  "Now, on every endpoint that supports it: offer X25519MLKEM768 (most widely deployed hybrid)",
                  "Set the group preference: SecP384r1MLKEM1024 first (CNSA), then X25519MLKEM768 "
                  "(interop with browsers), then secp384r1 as the classical fallback for clients without ML-KEM. "
                  "No classical group resists a quantum computer; secp384r1 is the one NSA PP-26-4956 does not name "
                  "(and the CNSA 1.0 group for NSS), so drop X25519 / P-256 fallbacks where clients allow",
                  "For NSS-only endpoints: restrict to TLS 1.3 + SecP384r1MLKEM1024 once all clients support it",
                  "Roll out to canary, check handshake errors and p99 latency, then fleet",
                  "Re-run the probe and record the negotiated group as evidence"],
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
        "acceptance": ["Probe shows SecP384r1MLKEM1024 negotiated (CNSA) or X25519MLKEM768 (NIST profile)",
                       "No increase in handshake failures after 7 days in production",
                       "Classical-only fallback documented with an end date"],
        "rollback": ["Restore the previous groups line; PQ groups are additive so fallback is safe"],
        "refs": ["NSA PP-26-4956 action 2", "RFC 10024 hybrid ML-KEM TLS groups (X25519MLKEM768 0x11EC, "
                 "SecP256r1MLKEM768 0x11EB, SecP384r1MLKEM1024 0x11ED)", "OpenSSL 3.5 release notes"],
    },
    "tls-code": {
        "title": "Make application TLS settings PQ-capable (version and groups)",
        "action": 2,
        "why": "Hard-coded TLS versions, cipher lists or curve preferences in code override library defaults "
               "and can block PQ key exchange even after the runtime is upgraded.",
        "prereqs": ["PQ-capable runtime (runtime-upgrade)"],
        "steps": ["Remove hard-coded legacy protocol constants (TLSv1, TLSv1_1, SSLv23 pinned to old versions)",
                  "Prefer library defaults over explicit curve lists; if a list is required, put ML-KEM hybrids first",
                  "Centralise TLS configuration in one module so future algorithm changes are one edit "
                  "(crypto agility)",
                  "Add an integration test that connects with -groups SecP384r1MLKEM1024 / X25519MLKEM768"],
        "snippets": {},  # filled from tls-config + legacy-tls at render time
        "verify": ["Unit/integration test asserting the negotiated group (e.g. Go ConnectionState().CurveID)",
                   "python3 scripts/pqc.py scan . --only code  # finding disappears"],
        "acceptance": ["No legacy TLS constants remain", "Negotiated group asserted in CI"],
        "rollback": ["Revert commit; defaults remain safe"],
        "refs": ["NSA PP-26-4956 action 2"],
    },
    "cloud-tls-policy": {
        "title": "Move managed load balancers / CDNs / gateways to PQ TLS policies",
        "action": 2,
        "why": "Managed TLS terminators negotiate key exchange on your behalf. Providers now publish TLS 1.3 "
               "policies with ML-KEM hybrids; the default policy usually is not one of them.",
        "prereqs": ["List the provider's PQ-capable policies (command below)", "Client compatibility check (TLS 1.3)"],
        "steps": ["Behind a CDN, split the connection in two. Client-to-edge hybrid ML-KEM is on by default at "
                  "the major CDNs (Vercel, Cloudflare, Fastly, CloudFront, Akamai, Google Cloud Load Balancing, "
                  "Azure Front Door, as of 2026-12). Edge-to-origin mostly is not: Cloudflare uses it only when the "
                  "origin supports it, and the others vary. Probe the public hostname to confirm the edge, then "
                  "probe the origin directly and fix that leg",
                  "List available policies and pick the TLS 1.3 policy that includes ML-KEM",
                  "Set it explicitly on every HTTPS/TLS listener, API gateway domain and CDN distribution (IaC)",
                  "Apply to staging; probe; then production",
                  "Add a policy-as-code guard (OPA/Conftest/tfsec custom rule) rejecting non-PQ policies"],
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
        "acceptance": ["Every internet-facing listener uses a PQ policy (IaC + probe evidence)",
                       "Behind a CDN: the origin leg negotiates ML-KEM too (probe the origin directly)"],
        "rollback": ["Switch the listener back to the previous policy (no downtime)"],
        "refs": ["Provider TLS policy documentation", "NSA PP-26-4956 action 2"],
    },
    "db-tls": {
        "title": "Database TLS: TLS 1.3, PQ groups, CNSA-strength server certificates",
        "action": 2,
        "why": "Database connections carry long-lived sensitive data (high HNDL value).",
        "prereqs": ["DB engine version linked to OpenSSL >= 3.5 (self-managed) or provider PQ support (managed)"],
        "steps": ["Require TLS for all client connections",
                  "Set minimum TLS 1.2 (1.3 where clients allow) and PQ groups where the engine exposes them",
                  "Rotate managed-DB CA to an RSA-4096 / ECC-384 CA bundle now; plan ML-DSA when offered",
                  "Update client trust bundles before rotating"],
        "snippets": {
            "aws": "resource \"aws_db_instance\" \"db\" {\n  ca_cert_identifier = \"rds-ca-ecc384-g1\"\n}",
            "postgres": "ssl = on\nssl_min_protocol_version = 'TLSv1.3'\n"
                        "ssl_groups = 'SecP384r1MLKEM1024:X25519MLKEM768:secp384r1'   # PostgreSQL 18+ (ssl_ecdh_curve before)",
            "mysql": "[mysqld]\nrequire_secure_transport = ON\ntls_version = TLSv1.3",
        },
        "verify": ["openssl s_client -starttls postgres -connect DB:5432 -groups X25519MLKEM768 </dev/null"],
        "acceptance": ["All DB connections TLS 1.2+; PQ group negotiated where supported"],
        "rollback": ["Revert parameter group / config; keep old CA bundle in trust store during rotation"],
        "refs": ["Provider DB TLS docs"],
    },
    "ssh-kex": {
        "title": "SSH: post-quantum key exchange first, remove SHA-1 / small-DH KEX",
        "action": 2,
        "why": "SSH sessions recorded today can be decrypted later unless the KEX is post-quantum. "
               "OpenSSH >= 9.9 offers mlkem768x25519-sha256 (default from 10.0; 10.1 warns on non-PQ KEX).",
        "prereqs": ["OpenSSH >= 9.9 on servers and clients (or vendor SSH with ML-KEM KEX)",
                    "Inventory of automation clients (CI, Ansible, SFTP partners) and their SSH versions"],
        "steps": ["Upgrade OpenSSH (or vendor SSH) on bastions and servers",
                  "Set KexAlgorithms with PQ first; keep curve25519-sha256 only as a transition fallback",
                  "For NSS/CNSA: mlkem1024nistp384-sha384 (RFC 10042) is not in upstream OpenSSH (RHEL/AlmaLinux "
                  "carry it as a downstream patch) - use an SSH implementation that offers it, or record "
                  "mlkem768x25519-sha256 as an interim POA&M item",
                  "Turn on logging of non-PQ key exchange (OpenSSH 10.6 sshd WarnWeakCrypto, on by default) and "
                  "use it to find the clients that still need upgrading",
                  "Remove diffie-hellman-group1-sha1, group14-sha1 and group-exchange-sha1",
                  "Reload sshd (keep an existing session open while testing)"],
        "snippets": {
            "ssh": "# /etc/ssh/sshd_config.d/50-pq.conf\n"
                   "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n"
                   "# CNSA 2.0 (implementations that support RFC 10042): KexAlgorithms mlkem1024nistp384-sha384",
        },
        "verify": ["ssh -Q kex | grep -Ei 'mlkem|sntrup'",
                   "ssh -vv HOST exit 2>&1 | grep 'kex: algorithm'",
                   "python3 scripts/pqc.py probe --ssh HOST:22"],
        "acceptance": ["All servers negotiate an ML-KEM (or sntrup761) hybrid KEX with current clients",
                       "No SHA-1 / group1 KEX offered"],
        "rollback": ["Remove the drop-in file and reload sshd"],
        "refs": ["OpenSSH 9.9 / 10.0 / 10.1 / 10.6 release notes", "https://www.openssh.org/pq.html", "RFC 10042",
                 "RFC 9941 (sntrup761x25519-sha512)"],
    },
    "ipsec-ike": {
        "title": "IPsec/IKEv2: add ML-KEM as an additional key exchange (RFC 9370; ML-KEM-1024 for CNSA 2.0)",
        "action": 2,
        "why": "VPN tunnels carry bulk traffic and are a prime HNDL target; NSA lists IPsec explicitly.",
        "prereqs": ["strongSwan >= 6.0 or vendor firmware with RFC 9370 + ML-KEM", "Peer support confirmed"],
        "steps": ["Upgrade the IKE daemon / appliance firmware",
                  "Add ke1_mlkem1024 (strongSwan) to IKE and ESP proposals, keeping ecp384 as the initial KE. "
                  "IKE_SA_INIT cannot be fragmented, so the ML-KEM exchange runs in IKE_INTERMEDIATE (RFC 9242), "
                  "which can: keep IKE fragmentation (RFC 7383; strongSwan fragmentation = yes, the default) on at "
                  "both peers, and expect slower setup on lossy links, where larger messages span more packets",
                  "Use aes256gcm16 + prfsha384 (CNSA)",
                  "Rekey and confirm the additional KE in SA listings"],
        "snippets": {
            "strongswan": "connections { site-a { proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024\n"
                          "  children { net { esp_proposals = aes256gcm16-ecp384-ke1_mlkem1024 } } } }",
            "libreswan": "# Libreswan: check your release for ML-KEM additional key exchange support;\n"
                         "ike=aes_gcm256-sha2_384;dh20",
        },
        "verify": ["swanctl --list-sas | grep -i mlkem"],
        "acceptance": ["All tunnels show an ML-KEM additional key exchange"],
        "rollback": ["Remove the ke1_ suffix and reload"],
        "refs": ["RFC 9370", "RFC 9242", "RFC 7383", "RFC 9958 section 12", "NSA PP-26-4956"],
    },

    # ------------------------------------------------------------------ action 3 (PKI)
    "pki-ca": {
        "title": "Stand up a post-quantum CA hierarchy (ML-DSA roots of trust; ML-DSA-87 for CNSA 2.0)",
        "action": 3,
        "why": "Every certificate migration depends on a PQ root and issuing CA, and roots take the longest to "
               "distribute into trust stores and devices. Verifiers move first: an attacker chooses which "
               "certificate to present, so a relying party that still trusts the classical root stays exposed "
               "however many services have moved. A trust path has migrated only when its relying parties stop "
               "trusting the classical root.",
        "prereqs": ["HSM firmware supporting ML-DSA-87 key generation and signing (confirm with vendor)",
                    "Updated CP/CPS covering ML-DSA", "Inventory of relying parties and their PQ certificate support",
                    "List of relying parties you cannot update (devices, partners, old clients) and how long each "
                    "keeps its trust anchors: they decide how long the classical root stays trusted"],
        "steps": ["Design: separate ML-DSA-87 root + issuing CA (parallel to the classical hierarchy); decide "
                  "whether composite or dual certificates are needed for mixed relying parties. Composites hedge "
                  "against a flaw in either algorithm; they do not finish the migration. Use explicitly defined "
                  "composite pairs (draft-ietf-lamps-pq-composite-sigs) with fresh component keys, never an existing "
                  "classical key; two related certificates (RFC 9763) work only where relying parties enforce that "
                  "both are used together (RFC 9958 section 13.3)",
                  "Key ceremony: generate the root key in the HSM, sign the root certificate, publish CRL/OCSP",
                  "Issue the subordinate CA; update ACME / cert-manager / internal CA tooling profiles",
                  "Distribute the new root to trust stores (OS images, JVM cacerts, containers, devices) as a root "
                  "in its own right. A cross-certificate from the classical root is only a bridge: chains through it "
                  "still rest on the classical algorithm",
                  "Devices that keep one trust anchor for decades: provision the PQ anchor (ML-DSA, or LMS/XMSS for "
                  "firmware) before they ship, and check their memory and handshake limits against ML-DSA sizes",
                  "Outside NSS, a long-lived root that signs rarely can be SLH-DSA (FIPS 205) where relying parties "
                  "verify it: its security rests on hash functions alone, independent of lattices, and its large "
                  "signatures (7,856 bytes and up) matter little at a root. CNSA 2.0 roots stay ML-DSA-87",
                  "Pilot ML-DSA leaf certificates on internal services with PQ-capable clients",
                  "Keep the classical CA until all relying parties validate ML-DSA, then remove the classical root "
                  "from their trust stores, with a date per relying party",
                  "Any classical root or issuing CA you create or re-key meanwhile: RSA-3072+ or P-384 (NSA "
                  "PP-26-4956 base size for roots; RSA-2048 only where legacy relying parties require it). This "
                  "meets the advisory; it does not make the root quantum-resistant"],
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
        "acceptance": ["PQ root and issuing CA operational in HSM", "Root distributed to all managed trust stores",
                       "At least one production service using an ML-DSA leaf",
                       "Done: relying parties no longer trust the classical root, or each exception has an owner and "
                       "an end date"],
        "rollback": ["Classical hierarchy remains authoritative until cut-over; PQ chain is additive"],
        "refs": ["NSA PP-26-4956 action 3", "RFC 9881 (ML-DSA in X.509)", "FIPS 204", "RFC 9958 section 13",
                 "IAB post-quantum authentication workshop, Prague 2026-10 (IETF blog, 2026-11-12)"],
    },

    # ------------------------------------------------------------------ action 4 (certificates, signing)
    "cert-reissue": {
        "title": "Certificates: automate issuance and short lifetimes; ML-DSA where relying parties accept it",
        "action": 4,
        "why": "Certificate keys are quantum-vulnerable at every classical size: NIST IR 8547 (final, 2026-10-27) "
               "deprecates RSA, ECDSA and EdDSA after 2030 and disallows them after 2035, so a larger classical key "
               "is not a post-quantum step. Automation is what changes the outcome: with automated issuance and "
               "short lifetimes, moving to ML-DSA is a renewal, not a project. No publicly trusted CA issues ML-DSA "
               "TLS certificates yet (CA/B Forum ballot SC-106 is a draft; Chrome is pursuing Merkle Tree "
               "Certificates from 2027), so public certificates need agility now. Private PKI can move to ML-DSA "
               "where relying parties validate it.",
        "prereqs": ["Certificate inventory with owners and expiry (this report's certificate findings)",
                    "Automated issuance (ACME / cert-manager / CA API) for each service"],
        "steps": ["Automate issuance and renewal for every listed certificate; update ACME clients and TLS stacks "
                  "so a fleet-wide re-issue is a routine job, not a project",
                  "Shorten lifetimes (90 days or less) so algorithm changes roll out with normal renewal",
                  "Public WebPKI: do not run a re-issue campaign only to change the classical key type or size; it "
                  "adds no quantum resistance. Keep automating and track CA and browser support for PQ certificates",
                  "Private PKI and internal mTLS: issue ML-DSA leaves from the PQ CA (pki-ca) where clients validate "
                  "them (OpenSSL 3.5+; Chrome 150+ accepts ML-DSA trust anchors in private PKI)",
                  "NSS (CNSA 2.0 profile): until ML-DSA-87 certificates are accepted, CNSA 1.0 sizes (P-384, "
                  "RSA-3072+, SHA-384) are the NSS interim rule. Move P-256 / Ed25519 certificates first (named by "
                  "NSA PP-26-4956)",
                  "Before moving a service to ML-DSA certificates, measure the handshake: each ML-DSA-65 "
                  "certificate adds about 5 KB (1,952-byte key, 3,309-byte signature). Test middleboxes, embedded "
                  "clients and DTLS (see legacy-tls)",
                  "Remove expired / unused certificates from the repository"],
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
        "acceptance": ["Every listed certificate renews automatically, with a lifetime of 90 days or less",
                       "ML-DSA leaves issued where relying parties validate them",
                       "NSS: no certificate below CNSA 1.0 sizes (P-384 / RSA-3072) remains"],
        "rollback": ["Keep previous cert/key until the new one is validated; renewal automation re-issues"],
        "refs": ["NSA PP-26-4956 action 4", "NIST IR 8547 (final, 2026-10-27)", "CNSA 1.0 parameters (NSS only)"],
    },
    "keystore-inventory": {
        "title": "Inventory opaque keystores (PKCS#12, JKS, PKCS#7)",
        "action": 1,
        "why": "Keystores hide algorithms behind passwords; they must be opened to know what to migrate.",
        "prereqs": ["Access to keystore passwords via the secrets manager (never paste into tickets)"],
        "steps": ["List entries and algorithms with the commands below",
                  "Record alias, key algorithm/size, signature algorithm, expiry and owner in the CBOM",
                  "If the keystore holds private keys and is committed to git: follow private-key-in-repo",
                  "Annotate the finding with the result (pqc.py annotate)"],
        "snippets": {
            "java": "keytool -list -v -keystore store.jks | grep -E 'Alias|Signature algorithm|Subject Public Key|Valid'",
            "openssl": "openssl pkcs12 -in store.p12 -nokeys -info | openssl x509 -noout -text | "
                       "grep -E 'Public Key Algorithm|Signature Algorithm'\n"
                       "openssl pkcs7 -in bundle.p7b -print_certs -noout",
        },
        "verify": ["Finding annotated with algorithm details; follow-up issue created if quantum-vulnerable"],
        "acceptance": ["Every keystore has a recorded algorithm and owner"],
        "rollback": ["n/a (read-only)"],
        "refs": ["NSA PP-26-4956 action 1"],
    },
    "private-key-in-repo": {
        "title": "Remove private keys from source control, rotate, and purge history",
        "action": 4,
        "why": "Anyone with repository access (or a leaked clone) holds the key. This is a present-day compromise "
               "regardless of algorithm; rotation is also the moment to move to CNSA-strength keys.",
        "prereqs": ["Identify where each key is used (certificate CN / SSH fingerprint in the finding evidence)"],
        "steps": ["Generate a replacement key in a KMS/HSM or secrets manager (P-384 now, ML-DSA-87 where supported)",
                  "Re-issue the certificate / rotate the SSH key and deploy",
                  "Revoke the old certificate / remove the old public key from authorized_keys",
                  "Delete the file and purge it from git history (coordinate a force-push)",
                  "Add secret scanning (pre-commit + CI) to block re-introduction",
                  "Test fixtures: generate keys at test time instead of committing them"],
        "snippets": {
            "git": "git filter-repo --invert-paths --path path/to/key.pem   # coordinate: rewrites history\n"
                   "# pre-commit: gitleaks protect --staged / trufflehog git file://. --since-commit HEAD",
        },
        "verify": ["git log --all -- path/to/key.pem  # empty after purge",
                   "python3 scripts/pqc.py scan . --only material"],
        "acceptance": ["No private keys in the repository or its history", "Old credentials revoked",
                       "Secret scanning enforced in CI"],
        "rollback": ["n/a - the exposed key must be treated as compromised"],
        "refs": ["NSA PP-26-4956 action 4"],
    },
    "committed-ciphertext": {
        "title": "Committed secrets and ciphertext: rotate, then re-encrypt to post-quantum or symmetric recipients",
        "action": 5,
        "why": "Ciphertext in git is harvested by design: every clone, fork and CI cache keeps it, including history. "
               "Anything wrapped to a classical public key (sops/age X25519 or PGP recipients, Sealed Secrets "
               "RSA-OAEP, git-crypt GPG key files, PGP or age messages) can be opened once that key falls. "
               "Re-encrypting does not remove old copies, so the secrets themselves must change.",
        "prereqs": ["List of every secret in each file (names only) and its owner",
                    "Tooling: sops >= 3.12.0 / age >= 1.3.0 for post-quantum age recipients, or a cloud KMS key"],
        "steps": ["Rotate the underlying secrets (new passwords, tokens, keys) - old ciphertext stays in history",
                  "sops: point .sops.yaml at symmetric KMS keys (AWS/GCP KMS, Vault transit) or age post-quantum "
                  "recipients (age1pq1...), remove X25519 / PGP / RSA recipients, then run sops updatekeys on "
                  "every file - one classical recipient is enough to expose the data key",
                  "Sealed Secrets has no post-quantum mode (RSA-OAEP): move these secrets to a KMS-backed secrets "
                  "manager synced into the cluster, or record a POA&M with restricted repository access",
                  "git-crypt wraps its repository key with GPG and cannot rotate it in place: migrate the files to "
                  "sops with KMS or PQ age recipients, then rotate the secrets",
                  "age / PGP files: re-encrypt to age -pq identities (age-keygen -pq, age >= 1.3.0) or delete them",
                  "Restrict who can read the repository, its forks and CI caches until rotation is complete",
                  "Add a CI check that fails when a classical recipient is added (re-run pqc-audit with --fail-on)"],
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
        "acceptance": ["Every secret that was ever committed under a classical recipient has been rotated",
                       "No classical public-key recipients remain in .sops.yaml or encrypted files"],
        "rollback": ["Keep the old private keys offline until every re-encrypted file is confirmed to decrypt"],
        "refs": ["age v1.3.0 release notes", "sops 3.12.0 changelog", "Sealed Secrets docs/developer/crypto.md",
                 "RFC 9980"],
    },
    "release-signing": {
        "title": "Release, artifact and OpenPGP keys: hardware custody now, ML-DSA / LMS signatures next",
        "action": 4,
        "why": "Signing keys authenticate everything you ship. NSA PP-26-4956 moves authentication from 'later' to "
               "'now' and names Ed25519 and P-256, the defaults of minisign/signify, cosign and modern GnuPG. A "
               "stolen signing key is the bigger day-to-day risk, so custody comes first.",
        "prereqs": ["Owner and storage location for every signing identity (PGP release keys, minisign/signify, "
                    "cosign, SSH commit-signing, code-signing certificates)"],
        "steps": ["Move private signing keys into hardware (HSM, cloud KMS or a hardware security key); none in the "
                  "repository or plaintext CI variables",
                  "Long-lived artifacts (firmware, installers, OS images): LMS/XMSS or ML-DSA-87 signatures (see "
                  "firmware-signing), dual-signed with the classical key during transition. Hash-based signatures "
                  "(LMS/XMSS, or SLH-DSA outside NSS) keep the longest-lived artifacts independent of lattices",
                  "OpenPGP: create RFC 9980 keys (ML-DSA-87+Ed448 for signing, ML-KEM-1024+X448 for encryption) where "
                  "verifiers support them (GnuPG >= 2.5.24 with --allow-9980) and publish them next to the "
                  "classical key; sign releases with both",
                  "Sigstore/cosign: no generally available ML-DSA signing as of 2026-11 - keep keys in KMS "
                  "(cosign generate-key-pair --kms ...) or use keyless signing with transparency-log monitoring, "
                  "and track the project's PQ work",
                  "minisign/signify are Ed25519-only: plan a second, PQ signature for the same artifacts",
                  "Publish key fingerprints and rotations through a second channel, and verify rotation requests "
                  "out of band - attackers will use PQC urgency as a phishing pretext"],
        "snippets": {
            "openpgp": "gpg --show-keys --with-colons KEYS.asc | awk -F: '/^pub|^sub/{print $1, $4, $5}'   "
                       "# field 4 = algorithm id (1 RSA, 22/27 EdDSA, 30/31 ML-DSA, 35/36 ML-KEM)",
            "cosign": "cosign generate-key-pair --kms awskms:///alias/release-signing   # key stays in KMS",
            "minisign": "# minisign / signify: Ed25519 only - keep the secret key offline / in hardware and add a\n"
                        "# second PQ signature (e.g. OpenPGP RFC 9980 ML-DSA) for long-lived artifacts",
        },
        "verify": ["python3 scripts/pqc.py scan .   # PGP-KEY / SIGN-* findings show the algorithms in use",
                   "gpg --verify release.tar.gz.asc release.tar.gz"],
        "acceptance": ["Every signing key has an owner and hardware custody",
                       "Long-lived artifacts carry a PQ (ML-DSA / LMS) signature",
                       "No signing private keys in the repository"],
        "rollback": ["Classical signatures continue during dual-signing; verifiers fall back to them"],
        "refs": ["NSA PP-26-4956 action 4", "RFC 9980", "GnuPG 2.5.24 announcement", "OpenSSH 10.6 release notes",
                 "CNSA 2.0 (LMS/XMSS for firmware)"],
    },
    "firmware-signing": {
        "title": "Re-sign software and firmware with LMS/XMSS or ML-DSA (ML-DSA-87 for CNSA 2.0)",
        "action": 4,
        "why": "Signed firmware and boot chains live for many years. CNSA 2.0 requires LMS/XMSS (SP 800-208) for "
               "firmware signing; ML-DSA-87 for general code signing.",
        "prereqs": ["Device boot ROM / bootloader able to verify LMS or XMSS (vendor confirmation)",
                    "HSM with stateful hash-based signature support and state management"],
        "steps": ["Choose LMS (or XMSS) single-tree parameters with SHA-256/192 or SHAKE per SP 800-208 / CNSA 2.0",
                  "Generate keys in the HSM; enforce state backup rules (one-time keys must never be reused)",
                  "Run stateful signing on one signer per key: no load-balanced or replicated signers, and never "
                  "restore key state from a backup, VM snapshot or HSM clone, since a reused state allows forgery. "
                  "A key that must outlive its HSM needs a planned state handover; short-lived keys that sign a batch "
                  "of images and are then retired avoid it (RFC 9958 section 8.2)",
                  "Size the tree for the key's lifetime signature count (a tree of height H signs 2^H times); "
                  "signatures grow with H (LMS with 32-byte hashes and W=8: 1,452 bytes at H=10, 1,772 at H=20)",
                  "Dual-sign (classical + LMS) during transition where bootloaders verify both",
                  "Update the secure-boot root key / key manifest in the next firmware release",
                  "Release-engineering runbook: signing ceremony, state accounting, monitoring of remaining signatures"],
        "snippets": {},
        "verify": ["Bootloader verifies the LMS-signed image on test hardware",
                   "Signature counter / state records reconciled after each signing"],
        "acceptance": ["All new firmware releases LMS/XMSS-signed", "Root of trust updated on fielded devices"],
        "rollback": ["Classical signature retained during dual-sign period"],
        "refs": ["NIST SP 800-208", "CNSA 2.0", "NSA PP-26-4956 action 4", "RFC 8554 (LMS)",
                 "RFC 9958 sections 8.2 and 10.3"],
    },

    # ------------------------------------------------------------------ action 5 (products / code)
    "kex-code": {
        "title": "Replace classical key establishment in code with ML-KEM (ML-KEM-1024 for CNSA 2.0)",
        "action": 5,
        "why": "RSA key transport and (EC)DH agreement in application code are harvest-now-decrypt-later exposed. "
               "Prefer a standard protocol (TLS 1.3 with PQ groups, HPKE with ML-KEM) over bespoke KEM use.",
        "prereqs": ["Identify the protocol: is this TLS-like transport (use TLS), message encryption (HPKE / CMS "
                    "KEMRecipientInfo), or key wrapping (KMS)?",
                    "PQ-capable library (versions below)", "A versioned wire format or algorithm identifier"],
        "steps": ["First check how the code uses keys. A KEM is not a drop-in for Diffie-Hellman: one KEM exchange "
                  "is either authenticated (which needs a round trip) or non-interactive, never both (RFC 9958 "
                  "section 9.1). Code that combines two static keys without a round trip (NaCl/libsodium crypto_box, "
                  "Noise patterns with static-static DH, X3DH, HPKE Auth modes, EDHOC's static-DH methods) needs a "
                  "protocol change: add a round trip in which each side encapsulates to the other's key, sign an "
                  "ephemeral KEM exchange with ML-DSA, or add a KEM beside the static DH as PQXDH and Noise's hfs "
                  "patterns do (post-quantum confidentiality; authentication stays classical). HPKE with ML-KEM has "
                  "no Auth mode: use Base mode and sign the message",
                  "Introduce an algorithm identifier in the message/key format (crypto agility)",
                  "Check sizes against every limit on the path (stored-key columns, length fields, packets, device "
                  "memory): ML-KEM-768/1024 encapsulation keys are 1,184/1,568 bytes and ciphertexts 1,088/1,568, "
                  "against 32 for an X25519 public key. Widen database columns first (pq-storage)",
                  "Generate ML-KEM-1024 key pairs; publish encapsulation keys where RSA/EC public keys were published",
                  "Sender: encapsulate, then derive the AES-256-GCM key with HKDF-SHA-384 over the shared secret and "
                  "everything the exchange should bind: the ciphertext, the recipient's public key and the protocol "
                  "context (session ID or transcript). A KEM alone gives no sender authentication, replay protection "
                  "or freshness, and several ciphertexts can carry the same secret, so never use a ciphertext as an "
                  "identifier (RFC 9958 sections 9.2.2 and 15.5)",
                  "Receiver: decapsulate; reject unknown algorithm identifiers. ML-KEM does not report a bad "
                  "ciphertext (implicit rejection returns an unrelated secret), so a failure shows up when the derived "
                  "key fails to authenticate: treat it as a transport error and start a fresh encapsulation",
                  "Optional hybrid: combine ECDH P-384 and ML-KEM-1024 with a standard combiner (the TLS 1.3 hybrid "
                  "groups, X-Wing or draft-irtf-cfrg-hybrid-kems, RFC 9370 for IKEv2), never XOR or an ad hoc "
                  "concatenation. It guards against a flaw in either half, not against a quantum break of lattices; "
                  "the algorithm identifier is what lets a second post-quantum KEM (HQC, once standardized) be added "
                  "later",
                  "Migrate stored data encrypted under RSA/ECDH-wrapped keys (re-wrap)",
                  "Remove the classical path once all peers are upgraded"],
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
        "verify": ["Round-trip unit test (encapsulate/decapsulate) plus a known-answer test from the library",
                   "Interop test against a second implementation (e.g. OpenSSL 3.5 CLI)",
                   "python3 scripts/pqc.py scan . --only code  # classical finding gone, ML-KEM positive present"],
        "acceptance": ["All key establishment in this component uses ML-KEM-1024 (CNSA) / ML-KEM-768+ (NIST)",
                       "Algorithm identifier in wire format; classical path removed or scheduled"],
        "rollback": ["Feature flag the new algorithm; keep decrypt-only support for old ciphertexts"],
        "refs": ["FIPS 203", "RFC 9180 HPKE + ML-KEM drafts", "RFC 9958 sections 9 and 15.5",
                 "NSA PP-26-4956 action 5"],
    },
    "web-push": {
        "title": "Web Push: keep secrets out of push payloads; adopt HPKE with ML-KEM when browsers ship it",
        "action": 5,
        "why": "RFC 8291 encrypts every push payload with ECDH on P-256, a classical key exchange on a curve NSA "
               "PP-26-4956 names, and the ciphertext passes through the browser vendor's push service (for example "
               "FCM, Mozilla autopush, Apple). The content key also depends on the subscription's 16-byte auth secret "
               "(RFC 8291 section 3.3), which the browser gives only to the application server. The push service, or "
               "anyone who records push traffic, cannot decrypt a payload by breaking ECDH alone, so Web Push is not "
               "a harvest-now-decrypt-later exposure on its own. What else protects a payload is that auth secret "
               "and how little the payload carries. RFC 8292 VAPID keys are ES256. The application cannot change the "
               "algorithm alone: browsers and push services must support a post-quantum scheme first, so the work "
               "within reach is defence in depth: put less in the payload.",
        "prereqs": ["List every field each push payload carries and classify it: credentials, message text, identifiers",
                    "List the payload's consumers: the web service worker, native apps, push relays"],
        "steps": ["Take credentials out of the payload: no access tokens or session secrets through a push service. "
                  "The client uses the session or token it already holds",
                  "Send a content-free push (a notification ID or a 'fetch now' signal); the client fetches the content "
                  "over TLS, where post-quantum key exchange is under your control",
                  "Keep any text that must stay in the payload short and non-sensitive (no private message bodies)",
                  "Treat each subscription's auth secret as a credential: it keeps recorded payloads unreadable. It "
                  "arrives with the subscription over your API's TLS (hybrid ML-KEM there: tls-config) and is stored "
                  "with the subscription; never log it or pass it to third parties",
                  "Track draft-thomson-webpush-hpke (individual draft, July 2026): it replaces RFC 8291 with HPKE and "
                  "makes the MLKEM768-X25519 hybrid mandatory to implement. Add it behind a capability check once "
                  "browsers and push services support it; keep RFC 8291 for older subscriptions",
                  "VAPID is ES256 only: keep the private key in a secrets manager or KMS and document a rotation. A "
                  "forged VAPID token lets an attacker push to subscriptions it already knows, not read payloads"],
        "snippets": {},
        "verify": ["In a test environment, decrypt one captured push payload: it carries no token and no message text",
                   "End-to-end test: the client still shows the notification after fetching it over TLS",
                   "python3 scripts/pqc.py scan . --only code  # Web Push findings stay until HPKE push ships; the "
                   "payload review is the evidence for this workstream"],
        "acceptance": ["No credentials in push payloads",
                       "Payloads carry identifiers only, or text the product owner accepts as public within its "
                       "secrecy period",
                       "A tracked item for HPKE / ML-KEM Web Push adoption"],
        "rollback": ["Feature-flag the content-free payload and fall back to the old payload for clients that cannot "
                     "fetch"],
        "refs": ["RFC 8291", "RFC 8292", "draft-thomson-webpush-hpke-00", "draft-ietf-hpke-pq",
                 "NSA PP-26-4956 action 5"],
    },
    "sig-code": {
        "title": "Replace classical signatures in code with ML-DSA (ML-DSA-87 for CNSA 2.0)",
        "action": 5,
        "why": "Signatures (RSA, ECDSA, EdDSA) can be forged once a CRQC exists. Long-lived signatures "
               "(documents, artefacts, licences, firmware) and trust anchors are the priority.",
        "prereqs": ["PQ-capable library", "Verifier inventory: who verifies these signatures and can they upgrade?"],
        "steps": ["First ask whether a signature is needed. If the signer is also the only verifier (sessions, "
                  "cookies, internal state), use HMAC-SHA-256 (HMAC-SHA-384 for CNSA 2.0) or an AEAD instead: "
                  "quantum-safe today, and small. Keep signatures where a third party must verify",
                  "Check sizes against every limit on the path (records, headers, URLs, cookies, packets, device "
                  "memory): ML-DSA-44/65/87 signatures are 2,420/3,309/4,627 bytes and public keys 1,312/1,952/"
                  "2,592 bytes, against 64 and 32 for Ed25519",
                  "Add algorithm identifiers / key IDs to signed formats",
                  "Generate ML-DSA-87 keys in KMS/HSM where possible (AWS KMS ML_DSA_87, others: check)",
                  "Sign the full message (pure ML-DSA or SLH-DSA). Pre-hashing, with HashML-DSA or by hashing before "
                  "calling the signer, makes a hash collision a forgery again (RFC 9958 section 10.4); keep it for an "
                  "HSM link or a message size that forces it",
                  "Dual-sign (classical + ML-DSA) while verifiers migrate; verifiers accept either, prefer ML-DSA",
                  "Where verifiers require both signatures (a hybrid or composite), generate fresh component keys and "
                  "use an explicitly defined pair. An existing RSA/ECDSA key reused as a component lets an attacker "
                  "strip the ML-DSA half and present the data as signed by the classical key alone (RFC 9958 section "
                  "13.3.3)",
                  "FN-DSA (draft FIPS 206) signing leaks through side channels unless the platform has constant-time "
                  "64-bit floating point; prefer ML-DSA on devices exposed to physical measurement",
                  "BBS selective-disclosure credentials (bbs-2023) have no standardized post-quantum replacement yet. "
                  "A quantum computer could forge them, but the privacy of proofs already shown holds (RFC 9958 "
                  "section 4): keep credential lifetimes short so they can be re-issued under a post-quantum scheme, "
                  "and track the W3C and IETF CFRG work",
                  "Switch verifiers to require ML-DSA; then stop classical signing",
                  "Re-sign long-lived artefacts"],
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
        "verify": ["Sign/verify unit tests + cross-implementation verification (OpenSSL CLI)",
                   "Verifier rejects classical-only signatures after cut-over date"],
        "acceptance": ["Signing uses ML-DSA-87 (CNSA) / ML-DSA-65+ (NIST), or a MAC where no third party verifies",
                       "All verifiers upgraded, and none accepts classical-only signatures after the cut-over date"],
        "rollback": ["Dual-sign period allows reverting verifiers without re-signing"],
        "refs": ["FIPS 204", "NSA PP-26-4956 action 5", "RFC 9958 sections 10 and 13",
                 "IAB post-quantum authentication workshop, Prague 2026-10 (IETF blog, 2026-11-12)"],
    },
    "jwt-signing": {
        "title": "JWT / JOSE: plan ML-DSA signing; protect JWE key agreement first",
        "action": 5,
        "why": "RS*/ES*/PS*/EdDSA tokens become forgeable with a CRQC; JWE using RSA-OAEP or ECDH-ES is "
               "harvest-now-decrypt-later exposed and should move first.",
        "prereqs": ["IdP / auth library roadmap for ML-DSA in JOSE (AKP key type, ML-DSA-* alg values)",
                    "JWKS rotation automation"],
        "steps": ["If the issuer is also the only verifier (session tokens, service-internal state), switch to HS256 "
                  "(HS384 for CNSA 2.0) with a managed secret such as a KMS HMAC key, or to an opaque reference: "
                  "quantum-safe today, with no change in token size",
                  "Shorten token lifetimes and automate JWKS key rotation (cheap agility win now)",
                  "Make verifiers select keys by kid/alg from JWKS (no hard-coded algorithms)",
                  "Before piloting ML-DSA, measure token size: an ML-DSA-65 signature alone is 3,309 bytes (about "
                  "4.4 KB base64url), more than a browser cookie holds (about 4 KB), so tokens in cookies or URLs "
                  "may have to move to headers or server-side references",
                  "JWE: replace RSA-OAEP / ECDH-ES with an ML-KEM based scheme when your library supports it, "
                  "or move confidentiality to TLS with PQ groups",
                  "Pilot ML-DSA-signed tokens for internal service-to-service auth",
                  "Switch IdP signing once relying parties verify ML-DSA"],
        "snippets": {
            "javascript": "// verify with JWKS + allowed algorithm list, never a single pinned alg\n"
                          "jwtVerify(token, createRemoteJWKSet(new URL(jwksUrl)), { algorithms: ['ES384', /* 'ML-DSA-87' */] })",
        },
        "verify": ["Token from the IdP validates via JWKS with the new alg in staging"],
        "acceptance": ["JWE uses no classical-only key agreement", "Verifiers algorithm-agile via JWKS",
                       "Tokens only their issuer verifies use HMAC, not a classical signature"],
        "rollback": ["Keep old key in JWKS until all tokens signed with it expire"],
        "refs": ["IETF COSE/JOSE ML-DSA drafts", "NSA PP-26-4956 action 5",
                 "IAB post-quantum authentication workshop, Prague 2026-10 (IETF blog, 2026-11-12)"],
    },
    "kms": {
        "title": "Cloud KMS / HSM keys: move asymmetric keys to PQ key specs",
        "action": 5,
        "why": "Data encrypted with AES-256 is not at risk; what matters is how its data keys are wrapped. RSA-OAEP, "
               "ECIES or asymmetric KMS wrapping can be harvested now and unwrapped later; symmetric (AES-256) "
               "envelope encryption cannot. Asymmetric KMS signing keys are forgery exposure.",
        "prereqs": ["Provider support for ML-DSA / ML-KEM key specs in your regions",
                    "Consumers of each key (key policy / IAM grants / CloudTrail usage)"],
        "steps": ["Create a PQ key (e.g. AWS KMS ML_DSA_87) alongside the classical key",
                  "Update signers to use the new key; verifiers to accept both during transition",
                  "For RSA decrypt/wrap keys: move to symmetric AES-256 envelope encryption, or ML-KEM key specs "
                  "(AWS KMS ML_KEM_1024 with ENCAPSULATE_DECAPSULATE; GCP ml-kem-1024)",
                  "Schedule deletion of the classical key after the transition window"],
        "snippets": {
            "aws": "resource \"aws_kms_key\" \"sign\" {\n  customer_master_key_spec = \"ML_DSA_87\"\n"
                   "  key_usage = \"SIGN_VERIFY\"\n}",
            "gcp": "# Cloud KMS: list PQ algorithms available in your location, then create a new key version\n"
                   "gcloud kms keys create sign-pq --keyring KR --location LOC --purpose asymmetric-signing "
                   "--default-algorithm pq-sign-ml-dsa-87",
            "azure": "# Key Vault / Managed HSM: confirm PQ key types for your SKU before planning",
        },
        "verify": ["aws kms describe-key --key-id KEY --query KeyMetadata.KeySpec"],
        "acceptance": ["No asymmetric classical KMS key used for new signatures/wrapping"],
        "rollback": ["Classical key retained (disabled, not deleted) until transition completes"],
        "refs": ["Provider KMS documentation", "NSA PP-26-4956 action 5"],
    },
    "runtime-upgrade": {
        "title": "Upgrade runtimes / base images to PQ-capable versions",
        "action": 5,
        "why": "Most PQ support arrives through the runtime: OpenSSL 3.5 (ML-KEM, ML-DSA, hybrid TLS groups), "
               "Go 1.24 (crypto/mlkem, X25519MLKEM768) / 1.26 (SecP384r1MLKEM1024) / 1.27 (crypto/mldsa), "
               "JDK 24+ (ML-KEM, ML-DSA APIs; hybrid TLS in JDK 27), .NET 10, Node.js 24.7+, Python 3.15 (ssl groups).",
        "prereqs": ["Regression test suite", "Container base image catalogue"],
        "steps": ["Bump the runtime / base image (Debian trixie, Alpine >= 3.22, UBI 10 ship OpenSSL 3.5)",
                  "Rebuild and run tests; check FIPS-mode implications if you run a validated module",
                  "Confirm PQ capability: openssl list -kem-algorithms | grep -i ml-kem",
                  "Pin minimum versions in CI (fail builds on older images)"],
        "snippets": {
            "docker": "FROM debian:trixie-slim   # OpenSSL 3.5\n# or: FROM alpine:3.22 / registry.access.redhat.com/ubi10",
            "go": "go 1.26   // go.mod: SecP384r1MLKEM1024 TLS; 1.27 for crypto/mldsa",
            "java": "# JDK 25 LTS for ML-KEM / ML-DSA APIs; JDK 27+ for hybrid PQ TLS groups (JEP 527)",
        },
        "verify": ["openssl version && openssl list -kem-algorithms | grep -i mlkem",
                   "go version", "java -version"],
        "acceptance": ["All images/runtimes at or above the PQ-capable minimum"],
        "rollback": ["Pin the previous image tag"],
        "refs": ["OpenSSL 3.5 release notes", "Go 1.24 / 1.26 / 1.27 release notes", "JEP 496 / 497 / 527"],
    },
    "pre-standard-pq": {
        "title": "Replace pre-standard PQ (Kyber / Dilithium / draft hybrids) with FIPS 203/204",
        "action": 5,
        "why": "Round-3 Kyber/Dilithium and X25519Kyber768Draft00 are not interoperable with the final standards "
               "and are being removed from clients and libraries.",
        "prereqs": ["Library version implementing final ML-KEM / ML-DSA"],
        "steps": ["Upgrade liboqs / BouncyCastle / CIRCL to versions with ML-KEM and ML-DSA",
                  "Rename algorithms: Kyber1024 -> ML-KEM-1024, Dilithium5 -> ML-DSA-87",
                  "TLS: X25519Kyber768Draft00 (0x6399) -> X25519MLKEM768 (0x11EC) / SecP384r1MLKEM1024",
                  "Re-generate keys (formats differ) and re-run interop tests"],
        "snippets": {},
        "verify": ["python3 scripts/pqc.py scan .  # no pq-prestandard findings"],
        "acceptance": ["No pre-standard algorithm identifiers remain"],
        "rollback": ["n/a - draft algorithms are being withdrawn"],
        "refs": ["FIPS 203", "FIPS 204"],
    },
    "pq-param-upgrade": {
        "title": "Raise PQ parameters to CNSA 2.0 levels",
        "action": 5,
        "why": "ML-KEM-512/768, ML-DSA-44/65, SLH-DSA and X25519MLKEM768 are NIST post-quantum but not CNSA 2.0.",
        "prereqs": ["Peers support the higher parameter set"],
        "steps": ["ML-KEM-512/768 -> ML-KEM-1024", "ML-DSA-44/65 -> ML-DSA-87",
                  "SLH-DSA -> ML-DSA-87 (general) or LMS/XMSS (firmware)",
                  "TLS: put SecP384r1MLKEM1024 ahead of X25519MLKEM768 (keep the latter for public interop)"],
        "snippets": {},
        "verify": ["Re-run scan/probe with --profile cnsa2"],
        "acceptance": ["Finding status becomes pq-safe under the cnsa2 profile"],
        "rollback": ["Lower parameter set remains NIST-acceptable while peers upgrade"],
        "refs": ["CNSA 2.0 algorithm table"],
    },
    "hand-written-pq": {
        "title": "Replace hand-written ML-KEM / ML-DSA with a vetted library or KMS/HSM API",
        "action": 5,
        "why": "The code implements lattice arithmetic itself (NTT, Barrett/Montgomery reduction, compression, "
               "sampling) instead of calling a vetted implementation. It has not had the review, constant-time "
               "checks and known-answer testing that libraries get: KyberSlash (2024) showed that one "
               "secret-dependent division leaks the key, and it hit several Kyber implementations, the reference "
               "code among them. It also fixes the algorithm in application code, so a parameter change or a "
               "security fix means editing and redeploying that code, which defeats crypto agility. Participants at "
               "the IAB post-quantum authentication workshop warned that AI coding agents which implement "
               "primitives themselves undermine crypto agility.",
        "prereqs": ["Find who added the code and why (git log / blame); list its callers and the keys and data it "
                    "protects",
                    "Choose the replacement: the platform library (OpenSSL >= 3.5, Go crypto/mlkem, JDK 24+, .NET 10, "
                    "aws-lc-rs, CryptoKit), a FIPS 140-3 validated module where required, or a KMS/HSM API (kms)"],
        "steps": ["Replace the hand-written code; do not patch or tune it",
                  "Route every caller through one small interface that takes an algorithm identifier (crypto "
                  "agility)",
                  "Back that interface with the vetted library or KMS/HSM call: ML-KEM-1024 / ML-DSA-87 for CNSA 2.0. "
                  "The kex-code (ML-KEM) and sig-code (ML-DSA) playbooks have per-language snippets",
                  "Check key and wire formats: libraries differ on private keys (64-byte seed or the expanded FIPS "
                  "203 / 204 key). Re-generate keys the hand-written code produced unless they round-trip",
                  "Rotate keys the hand-written code generated or used wherever an attacker could time it",
                  "Delete the hand-written arithmetic (NTT, reduction, zetas tables, compression, sampling)",
                  "Tell AI coding agents that work on this code to call the library and never implement primitives"],
        "snippets": {},
        "verify": ["python3 scripts/pqc.py scan . --only code  # no ANY-PQ-HANDWRITTEN findings",
                   "The library's known-answer tests (or NIST ACVP vectors) pass through the new interface",
                   "Keys, ciphertexts and signatures interoperate with a second implementation (e.g. OpenSSL 3.5 "
                   "CLI)"],
        "acceptance": ["No hand-written ML-KEM / ML-DSA arithmetic outside vendored, vetted libraries",
                       "Every post-quantum operation goes through the vetted library or KMS/HSM behind an algorithm "
                       "identifier"],
        "rollback": ["Keep the old code decapsulate/verify-only behind a flag until stored data and peers have moved, "
                     "then delete it"],
        "refs": ["FIPS 203", "FIPS 204", "KyberSlash (Bernstein et al., 2024)", "NSA PP-26-4956 action 5",
                 "IAB post-quantum authentication workshop, Prague 2026-10 (IETF blog, 2026-11-12)"],
    },
    "pq-storage": {
        "title": "Widen storage sized for classical keys and signatures",
        "action": 5,
        "why": "Post-quantum public keys and signatures are tens of times larger than classical ones: an ML-DSA-65 "
               "public key is 1,952 bytes and its signature 3,309, against 32 and 64 for Ed25519. A database column "
               "or fixed-size field declared for the classical size rejects or silently truncates the new value, so "
               "the migration fails at the database, often first in production, not in the crypto code. Widening is "
               "cheap now and slow later: large tables need online migrations, and every API, cache and device on "
               "the path has a limit of its own.",
        "prereqs": ["List every reader and writer of the column (services, ETL, reports, backups, replicas) and the "
                    "table's size, to choose an online migration where it is large"],
        "steps": ["Confirm what the column holds: an asymmetric public key or signature, not a fingerprint, key ID, "
                  "HMAC, password hash or user text. If it is not, annotate the finding false_positive",
                  "Size it for the target in its encoding. ML-DSA-65: public key 1,952 bytes (2,604 base64 "
                  "characters), signature 3,309 (4,412). ML-DSA-87 for CNSA 2.0: 2,592 (3,456) and 4,627 (6,172). "
                  "Hex doubles the bytes. Hybrid and composite keys add the classical part, and SLH-DSA signatures "
                  "run from 7,856 to 49,856 bytes. Prefer an unbounded type (TEXT, bytea, BLOB, VARBINARY(MAX)) and "
                  "store an algorithm identifier next to the value",
                  "Change the model and ship the migration together: an ORM annotation alone does not alter an "
                  "existing table",
                  "Widen large tables without downtime: PostgreSQL widens varchar or turns it into text without a "
                  "rewrite; on MySQL use an online schema-change tool (gh-ost, pt-online-schema-change); otherwise "
                  "expand and contract (add the wide column, backfill, switch reads and writes, drop the old one)",
                  "Follow the value end to end: API and form validators, protobuf / nanopb max_size, caches and "
                  "queues with item limits, log and audit fields, HSM object limits, QR codes, NFC tags and other "
                  "small transports",
                  "Never hard-code key, signature or buffer lengths in application code: take them from the library "
                  "for the algorithm in use"],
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
        "verify": ["In staging, store and read back a real ML-DSA-65 public key and signature (ML-DSA-87 under CNSA "
                   "2.0) through the application, in the column's encoding, and compare them byte for byte",
                   "python3 scripts/pqc.py scan . --only code  # no ANY-PQ-STORAGE findings"],
        "acceptance": ["Every column and field that holds a public key or signature takes the target's size in its "
                       "encoding, or is unbounded",
                       "An algorithm identifier is stored next to each key and signature"],
        "rollback": ["Widening is backward compatible: keep the wider column and roll back the application, not the "
                     "schema"],
        "refs": ["FIPS 204 (ML-DSA sizes)", "FIPS 205 (SLH-DSA sizes)", "NSA PP-26-4956 action 5",
                 "pqc101.com (2026-12-03): sizes and the checks that catch migrations out"],
    },
    "hd-wallet": {
        "title": "Protect extended keys and plan HD wallet derivation for post-quantum signatures",
        "action": 5,
        "why": "A BIP-32 wallet derives every key from one seed. A non-hardened child key is the parent key plus "
               "HMAC-SHA512(chain code, parent public key || index), and the extended public key (xpub: public key "
               "and chain code) is all it takes to compute that offset. Whoever holds an xpub and breaks one key of "
               "its subtree with a quantum computer, the xpub's own or any child seen on-chain, has every "
               "non-hardened private key under it, including addresses never spent from. Xpubs are copied to "
               "watch-only servers, payment processors and backups and kept for years, so a copy taken today is "
               "enough. Hardened derivation and the seed hold: they pass the parent private key through HMAC-SHA512. "
               "ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) define no public child derivation, so deriving fresh "
               "addresses from an xpub has no standardised post-quantum equivalent; constructions exist as research "
               "only.",
        "prereqs": ["List each wallet, its derivation paths, and every system that stores or receives its extended "
                    "public keys and descriptors"],
        "steps": ["An extended private key (xprv, tprv, ...) in the repository comes first: every key under it is "
                  "compromised today, whatever the algorithm, and a wallet key cannot be revoked. Create a new seed "
                  "offline and move the funds, then delete the file, purge it from git history and add secret "
                  "scanning. A testnet key matters only if its seed is also used on mainnet",
                  "Find every copy of each xpub and descriptor: watch-only and payment servers, databases, backups, "
                  "logs, analytics, support tools, PSBT files, third-party APIs and block explorers",
                  "Treat an xpub as confidential: access control and encryption at rest like other key material, "
                  "never in logs, URLs or source. Load it from a secrets manager",
                  "Keep a hardened level between the seed and every exported xpub (the account level of BIP-44, 49, "
                  "84 and 86: m/purpose'/coin'/account'). Never export a master key or a key above a non-hardened "
                  "step, and give each service or counterparty its own hardened account, so one xpub exposes one "
                  "account",
                  "Do not reuse addresses. An output that holds only a hash of the key (P2PKH, P2WPKH, P2WSH) "
                  "reveals the key when it is spent; a Taproot output, a reused address and an account-model chain "
                  "publish it. The hash protects an address only while the xpub above it stays private",
                  "Seeds: Shor's algorithm does not apply to a BIP-39 seed. A 12-word seed has 128 bits of entropy, "
                  "the level of AES-128 (NIST category 1); Grover's search is a threat to it only in an idealised "
                  "model. Use 24 words (256 bits) where CNSA 2.0 applies, since it requires AES-256 strength",
                  "Plan address generation that needs no public derivation: let the signing device export batches "
                  "of addresses for servers to hand out, and store the algorithm and derivation scheme next to each "
                  "key so a post-quantum scheme can be added",
                  "Follow the chain's own migration: wallet signatures change only when the protocol does (for "
                  "Bitcoin, BIP-360 is a draft and defines no post-quantum signature scheme). Keep seeds and "
                  "derivation records, since migration and recovery proposals start from them"],
        "snippets": {
            "wallet": "# Bitcoin Core: the descriptors a wallet holds, each key with its origin path\n"
                      "bitcoin-cli listdescriptors\n"
                      "# [d34db33f/84h/0h/0h]xpub.../0/*  -> the xpub sits below three hardened steps: an account key\n"
                      "# xpub.../84/0/0/*                 -> no hardened step: this xpub covers the whole wallet",
            "git": "git filter-repo --invert-paths --path path/to/wallet-file   # coordinate: rewrites history\n"
                   "# purging does not un-leak the key: move the funds to a new seed first",
        },
        "verify": ["python3 scripts/pqc.py scan . --only material  # no KEY-XPRV-IN-REPO; each KEY-XPUB left is triaged",
                   "Every exported xpub is a hardened account key, and no two services share one"],
        "acceptance": ["No extended private key in the repository or its history, and the funds of any that was "
                       "there have moved",
                       "Every copy of an xpub or descriptor has an owner, access control and encryption at rest",
                       "A written plan for generating addresses without public derivation"],
        "rollback": ["None for a leaked extended key: only moving the funds removes the exposure"],
        "refs": ["BIP-32", "BIP-39", "SLIP-132", "BIP-360 (draft)", "FIPS 204", "FIPS 205",
                 "IACR ePrint 2026/380 (lattice HD wallets; research)", "NSA PP-26-4956 action 5"],
    },
    "weak-hash": {
        "title": "Replace MD5 / SHA-1 (and SHA-256 under CNSA 2.0) in security uses",
        "action": 5,
        "why": "MD5 and SHA-1 are collision-broken today. CNSA 2.0 requires SHA-384 or SHA-512.",
        "prereqs": ["Classify each use: security (signatures, MACs, integrity of untrusted input) vs non-security "
                    "(cache keys, ETags, dedup) - triage non-security uses as accepted"],
        "steps": ["Security uses: switch to SHA-384/512 (or SHA3-384/512); HMAC-SHA-384",
                  "Passwords: use a password hash (Argon2id / scrypt / PBKDF2-SHA-512), not a bare digest",
                  "Store algorithm identifiers alongside stored digests for migration",
                  "Non-security uses: annotate as accepted (pqc.py annotate ... --triage accepted_risk)"],
        "snippets": {
            "python": "hashlib.sha384(data).hexdigest()",
            "go": "sum := sha512.Sum384(data)",
            "java": "MessageDigest.getInstance(\"SHA-384\")",
            "javascript": "crypto.createHash('sha384').update(data).digest('hex')",
            "csharp": "SHA384.HashData(data)",
        },
        "verify": ["Unit tests updated; scan shows no MD5/SHA-1 in security paths"],
        "acceptance": ["No MD5/SHA-1 in security-relevant code"],
        "rollback": ["Dual-compute during migration of stored digests"],
        "refs": ["NIST SP 800-131A", "CNSA 2.0"],
    },
    "weak-cipher": {
        "title": "Replace weak/legacy symmetric ciphers with AES-256-GCM",
        "action": 5,
        "why": "DES, 3DES, RC4, Blowfish and ECB mode are weak today; CNSA 2.0 requires AES-256.",
        "prereqs": ["Inventory of data encrypted under the old cipher"],
        "steps": ["Use AES-256-GCM with unique 96-bit nonces (or AES-256-GCM-SIV where nonce reuse is a risk)",
                  "Version ciphertext formats; re-encrypt stored data lazily or in a backfill job",
                  "Remove legacy suites from TLS/SSH cipher lists"],
        "snippets": {
            "python": "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
                      "key = AESGCM.generate_key(bit_length=256)",
            "go": "block, _ := aes.NewCipher(key32) // 32-byte key\naead, _ := cipher.NewGCM(block)",
            "java": "Cipher.getInstance(\"AES/GCM/NoPadding\")  // 256-bit key",
            "ssh": "Ciphers aes256-gcm@openssh.com,aes256-ctr",
        },
        "verify": ["Scan shows no weak-cipher findings"],
        "acceptance": ["AES-256 used for all new encryption"],
        "rollback": ["Decrypt-only support for legacy ciphertexts until re-encrypted"],
        "refs": ["CNSA 2.0", "NIST SP 800-131A"],
    },
    "ssh-hostkeys": {
        "title": "SSH host keys: remove DSA/small RSA, add ML-DSA host keys (OpenSSH 10.6+)",
        "action": 5,
        "why": "Host-key signatures are forgery exposure rather than harvest-now-decrypt-later, so this follows the "
               "KEX work. OpenSSH 10.6 (2026-10-06) enables ssh-mldsa44-ed25519 composite keys (experimental in 10.4 "
               "under @openssh.com names - regenerate those); 10.6p2 also accepts it as an SSH CA signature "
               "algorithm. ML-DSA-44 is NIST PQ but not CNSA 2.0 (ML-DSA-87). Ed25519 and nistp256 host keys are "
               "named by NSA PP-26-4956.",
        "prereqs": ["Inventory of host keys and known_hosts / SSH CA usage",
                    "OpenSSH >= 10.6 on the servers and on the clients that should verify ML-DSA host keys"],
        "steps": ["Remove ssh-dss and RSA < 3072 host keys",
                  "Where servers run OpenSSH >= 10.6: generate an ssh-mldsa44-ed25519 host key and list it first; "
                  "keep a classical host key for older clients",
                  "Classical fallback for older peers: ecdsa-sha2-nistp384 (or RSA-3072+ with rsa-sha2-512) rather "
                  "than ssh-ed25519 / nistp256. It is not quantum-resistant, but NSA PP-26-4956 does not name it",
                  "Adopt short-lived SSH certificates so host-key algorithms change centrally; from 10.6p2 the SSH "
                  "CA itself can sign with ssh-mldsa44-ed25519",
                  "For NSS: record ML-DSA-44 as interim (POA&M) until an ML-DSA-87 SSH profile is available"],
        "snippets": {
            "ssh": "# OpenSSH >= 10.6\nssh-keygen -t mldsa44-ed25519 -N '' -f /etc/ssh/ssh_host_mldsa44_ed25519_key\n"
                   "HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key\n"
                   "HostKey /etc/ssh/ssh_host_ecdsa_key        # ssh-keygen -t ecdsa -b 384 for older clients\n"
                   "HostKeyAlgorithms ssh-mldsa44-ed25519,ecdsa-sha2-nistp384,rsa-sha2-512",
        },
        "verify": ["ssh -Q key | grep -i mldsa",
                   "ssh -vv HOST exit 2>&1 | grep -i 'Server host key'",
                   "python3 scripts/pqc.py probe --ssh HOST:22"],
        "acceptance": ["No DSA / RSA < 3072 host keys",
                       "ML-DSA host key offered by every server on OpenSSH >= 10.6", "Host keys distributed via SSH CA"],
        "rollback": ["Keep the previous host key configured until clients trust the new one"],
        "refs": ["OpenSSH 10.4 / 10.6 / 10.6p2 release notes", "CNSA 2.0", "NSA PP-26-4956"],
    },
    "ssh-keys": {
        "title": "SSH user keys: rotate weak keys, move to ML-DSA keys and an SSH CA",
        "action": 5,
        "why": "User-key signatures are forgery exposure; DSA and small RSA keys are weak today and NSA PP-26-4956 "
               "names Ed25519 and P-256. OpenSSH 10.6 supports ssh-mldsa44-ed25519 user keys.",
        "prereqs": ["authorized_keys inventory", "OpenSSH versions of the servers each key logs in to"],
        "steps": ["Revoke ssh-dss and RSA < 3072 keys",
                  "Where every target server runs OpenSSH >= 10.6: issue ssh-mldsa44-ed25519 keys "
                  "(ssh-keygen -t mldsa44-ed25519)",
                  "Elsewhere: ecdsa-sha2-nistp384 keys (a fallback the advisory does not name, not a PQ step). "
                  "Hardware-backed sk- keys (FIDO2) stop key theft today but use "
                  "Ed25519 / P-256 - pair them with short-lived certificates and plan the PQ swap",
                  "Move to short-lived SSH certificates from a central SSH CA",
                  "Commit-signing keys (git gpg.format=ssh): rotate the same way and update allowed_signers"],
        "snippets": {"ssh": "ssh-keygen -t mldsa44-ed25519 -C user@host     # OpenSSH >= 10.6\n"
                            "ssh-keygen -t ecdsa -b 384 -C user@host       # older servers"},
        "verify": ["ssh-keygen -lf ~/.ssh/authorized_keys"],
        "acceptance": ["No DSA / RSA < 3072 user keys", "ML-DSA keys used wherever servers support them"],
        "rollback": ["Keep the old key in authorized_keys until the new one is confirmed, then remove it"],
        "refs": ["OpenSSH 10.6 release notes", "NSA PP-26-4956"],
    },

    # ------------------------------------------------------------------ inventory / assets (actions 1, 6)
    "inventory": {
        "title": "Confirm and record cryptographic usage",
        "action": 1,
        "why": "Library presence or ambiguous matches need confirmation before they can be planned.",
        "prereqs": [],
        "steps": ["Read the code at each location; decide whether it is security-relevant",
                  "Annotate: confirmed (and re-classify) / false_positive / test_only",
                  "Record owner and data classification in .pqc/context.json"],
        "snippets": {},
        "verify": ["pqc.py annotate --finding ID --triage ..."],
        "acceptance": ["No un-triaged inventory items remain"],
        "rollback": ["n/a"],
        "refs": ["NSA PP-26-4956 action 1"],
    },
    "asset-vendor": {
        "title": "Vendor-dependent assets: obtain PQ roadmap, CBOM and upgrade path",
        "action": 5,
        "why": "Appliances, HSMs, SaaS and embedded devices only become PQ-capable through vendor releases; "
               "from 2027-01-01 new NSS acquisitions must be CNSA 2.0 compliant.",
        "prereqs": ["Asset owner and contract/renewal dates"],
        "steps": ["Ask the vendor, in writing and with dates: which FIPS algorithms and parameter sets "
                  "(ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA, LMS/XMSS) on which interfaces; whether they are enabled "
                  "by default or only supported; the roadmap for ML-KEM, ML-DSA, SLH-DSA and HQC; whether algorithms "
                  "change by software or firmware update, without a hardware refresh; the FIPS 140-3 status of the PQ "
                  "module; and a CBOM",
                  "Treat 'quantum-proof' or 'quantum-safe' without a named algorithm and parameter set as no answer, "
                  "and QKD as no substitute for PQC (NSA does not recommend it for NSS)",
                  "Ask for the full lead time, not only the patch date: replacement hardware (PQC-capable TPMs, secure "
                  "elements, smart cards and their readers, CPUs with PQC acceleration), integration, testing and "
                  "recertification (FIPS 140-3). Migration time is usually years (RFC 9958 section 7); record it as "
                  "upgradeability (assets.csv, or the component in context.json) so the score counts it",
                  "Add the contract clause to renewals and new procurement (CNSA 2.0 / FIPS 203-205)",
                  "Schedule firmware upgrades into maintenance windows as releases land",
                  "If no roadmap before the deadline: plan replacement or move to asset-isolate"],
        "snippets": {"procurement": "Contract clause: 'Product shall support CNSA 2.0 algorithms (ML-KEM-1024, "
                                    "ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512) for all cryptographic functions by "
                                    "<date>, enabled by default, provide a CBOM naming each algorithm and parameter "
                                    "set, allow algorithm changes by software or firmware update without hardware "
                                    "replacement, give notice before any cryptographic change, and disable non-CNSA "
                                    "algorithms by configuration.'"},
        "verify": ["Vendor CBOM received",
                   "Probe / config evidence after firmware upgrade: the algorithm is enabled, not only supported"],
        "acceptance": ["Every vendor asset has a dated PQ roadmap or a replacement decision"],
        "rollback": ["n/a"],
        "refs": ["NSA PP-26-4956 actions 5-6", "CNSA 2.0 acquisition timeline", "RFC 9958 section 7"],
    },
    "asset-isolate": {
        "title": "Isolate and monitor systems that cannot be upgraded (POA&M)",
        "action": 6,
        "why": "NSA action 6: systems that cannot move to PQ yet must be isolated, monitored for weak crypto "
               "in live traffic, and tracked in a POA&M.",
        "prereqs": ["Asset owner, data flows and dependencies"],
        "steps": ["Segment the asset; restrict who can reach it",
                  "Tunnel its traffic through a PQ-protected path (PQ VPN / TLS proxy with ML-KEM)",
                  "Monitor: alert on classical-only handshakes from/to the asset (Zeek/Suricata TLS & SSH logs)",
                  "Record a POA&M entry: risk, compensating controls, owner, replacement date and budget",
                  "Review quarterly; replace at end of life with CNSA 2.0 equipment"],
        "snippets": {"zeek": "# zeek: ssl.log 'curve' / ssh.log 'kex_alg' fields - alert when not ML-KEM based"},
        "verify": ["Network ACLs reviewed", "Monitoring alert tested", "POA&M entry approved"],
        "acceptance": ["Compensating controls in place and documented with an end date"],
        "rollback": ["n/a"],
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
