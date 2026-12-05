# PQC baseline: NSA PP-26-4956, CNSA 2.0, EO 14412, NIST

This file gives the baseline as of **2026-12-03**. The rules engine (`scripts/pqcaudit/rules/algorithms.py`,
`risk.py`) encodes exactly the content of this file. If a date or a parameter in this file disagrees with a newer
primary source, use the primary source. Then update this file and the rule tables together.

## 1. What NSA asked for (Dec 2, 2026)

Sources:
- Press release: *"NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security
  Systems"* (https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/).
- Cybersecurity Advisory **PP-26-4956**, *"Immediate Actions to Push Toward Post-Quantum"*. The PDF is on
  media.defense.gov. Read the primary text before you quote it.

The advisory gives three steps (**inventory → assess risk → triage and implement**) and six immediate actions.
Each finding and each workstream in the plan maps to one of the actions.

| # | NSA action | What the tool looks for |
|---|---|---|
| 1 | Inventory cryptography: TLS, IPsec, SSH, PKI and certificates, code signing, Wi-Fi, identity and firmware validation. Record the owner and the patch level. | Everything. The CBOM (`cbom.cdx.json`), unknown or opaque cryptography (keystores, encrypted keys) and context coverage. |
| 2 | Move TLS services to **TLS 1.3** with post-quantum or hybrid key establishment. TLS 1.2 under CNSA 1.0 is allowed only where TLS 1.3 is not possible. | Protocol versions, TLS group lists, cloud TLS policies, and the negotiated group from live probes. |
| 3 | Set up **post-quantum CAs and roots of trust**. | CA certificates, private CAs (AWS Private CA, cert-manager issuers), trust stores. |
| 4 | **Replace certificates.** **Re-sign** software and firmware (LMS or XMSS for firmware). | Leaf certificates, ACM, Key Vault and GCP certificates, code-signing keys and firmware-signing keys. |
| 5 | **Update products** to enable post-quantum algorithms and to remove defaults that are not post-quantum. | Code APIs, libraries and runtimes, KMS key specs, SSH, IPsec, JWT. |
| 6 | **Isolate and monitor** the assets that you cannot upgrade at this time. Detect weak cryptography in traffic. Track it in POA&Ms. | Hardware-fixed or vendor-dependent assets (asset CSV), accepted risks. |

### Primitives the advisory names, and how the tool treats them
The inventory action names these primitives:
- DSA
- ECDH and ECDSA on curves other than P-384 and P-521
- EdDSA
- deprecated DH groups
- pairing-based cryptography

The advisory cites recent AI-assisted ("Frontier SI") cryptanalysis results. Those results are not published. RSA is
not on that list. For roots of trust, the advisory asks for RSA-3072 or P-384 as the base size. RSA-2048 is only for
legacy.

Filippo Valsorda's reading of the advisory (https://words.filippo.io/nsa-advisory/, 2026-12-02) is that 256-bit
elliptic curves are possibly weaker than people believed. His conclusion is to remove them from key exchange first.
The engine follows that reading:
- Findings on the named primitives carry `extra.nsa_flagged` and have a P1 floor. Their key exchange on
  internet-facing or partner-facing components has a P0 floor. See `risk-model.md`.
- The advisory does not name RSA-3072+, DH-3072+, P-384 or P-521, so they keep their normal score. These larger sizes
  are not a post-quantum step:
  - A quantum computer can break them, as it can break each classical public key.
  - NIST IR 8547 (final) deprecates them after 2030.
  - The CNSA 1.0 sizes are an NSS rule (`cnsa2`), not general guidance.
- RSA-2048 CA keys have a P1 floor.

The plan follows this priority order:
1. Remove 256-bit ECC from **key exchange** now with an ML-KEM hybrid. X25519MLKEM768 has the widest deployment.
   SecP384r1MLKEM1024 is the CNSA hybrid.
2. Do **authentication** next. Use ML-DSA where the ecosystem allows it, and RSA-3072+ or P-384 in other cases. That
   is the base size of the advisory, and it does not resist a quantum computer. RSA-2048 is a legacy fallback. The
   public WebPKI has no ML-DSA at this time, so private PKI and SSH come first. Public certificates need automation
   and short lifetimes (see section 7).
3. Do all other work faster than the original CNSA 2.0 calendar.
4. Keep a contingency plan to rotate everything at one time if attacks improve faster than planned. Rehearse the
   plan.

Give facts in proportion. The advisory says to move now. A joint ONCD, NSA and CISA statement (cisa.gov, 2026-12-02)
says that the findings affect some cryptography in use but are not an immediate and widespread threat. The advisory
and the statement do not say that RSA or ECC are broken today. Ordinary vulnerabilities (remote code execution,
leaked keys) are still the more probable attack. The plan does not replace patching.

On 2026-12-02, these companies issued a joint statement: Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft,
OpenAI and Oracle. The statement supports the call of the US government to move to the NIST post-quantum algorithms
as soon as possible. The lattice result of 2026-11-30 (section 9) does not change these facts.

### Ciphertext and signing keys in the repository
A secret that you commit in encrypted form is exposed to harvest-now-decrypt-later by design. That is, an attacker
can record the ciphertext today and decrypt it later with a quantum computer. Each clone, each fork and each CI cache
keeps the ciphertext. As a result, classical recipients are a harvest-now-decrypt-later exposure even after the live
secret changes. Rotate the secret first. Then encrypt it again.

These are the facts as of 2026-12-03:
- **age 1.3.0** adds post-quantum recipients: `age1pq1…` with the stanza `mlkem768x25519`. Generate them with
  `age-keygen -pq`. Of the tagged variants for hardware keys, only `mlkem768p256tag` is post-quantum. `p256tag` is
  classical.
- **sops 3.12.0** supports age post-quantum recipients.
- **Sealed Secrets** wraps each AES-256-GCM session key with RSA-OAEP (SHA-256, RSA-4096 by default).
- **git-crypt** wraps the repository key to the OpenPGP key of each user in `.git-crypt/keys/<name>/<n>/<FPR>.gpg`.
- **OpenPGP**: RFC 9980 assigns the post-quantum algorithm ids 30 to 36 (ML-KEM + X25519 or X448, ML-DSA + Ed25519 or
  Ed448, SLH-DSA). GnuPG 2.5.24 accepts them with `--allow-9980`.
- **cosign** keys are ECDSA P-256 (no GA ML-DSA). **minisign** and **signify** keys are Ed25519.

Rotate release-signing keys into hardware custody first. Then rotate them to ML-DSA-87, or to LMS or XMSS, where
verifiers support the algorithm.

## 2. CNSA 2.0 algorithms (profile `cnsa2`, the default)

| Use | Required | Notes |
|---|---|---|
| Key exchange | **ML-KEM-1024** (FIPS 203) | NSA does not require a hybrid. If a deployment uses hybrid TLS, **SecP384r1MLKEM1024** (RFC 10024 codepoint 0x11ED) is the only one of the three RFC 10024 hybrids with CNSA parameters. `MLKEM1024` (pure) also qualifies. |
| Signatures | **ML-DSA-87** (FIPS 204) | ML-DSA-44 and ML-DSA-65 are post-quantum for NIST, but they are below the CNSA parameters. |
| Software and firmware signing | **LMS or XMSS** (single-tree, SP 800-208) | CNSA 2.0 excludes HSS and XMSS^MT (multi-tree). It also allows ML-DSA-87. |
| Symmetric | **AES-256** | The tool flags AES-128, AES-192 and ChaCha20 as `below-cnsa-strength`. |
| Hashing | **SHA-384 or SHA-512** | CNSA 2.0 allows SHA-256 only inside LMS and XMSS. CNSA 2.0 restricts SHA-3. |
| Not CNSA | SLH-DSA (FIPS 205), FN-DSA (FIPS 206), HQC, X25519MLKEM768, SecP256r1MLKEM768, mlkem768x25519-sha256 (SSH) | The tool reports these as `pq-safe-not-cnsa`. That status is for a NIST post-quantum algorithm that is not at CNSA 2.0 parameters. |

CNSA 1.0 parameters (P-384, RSA ≥ 3072, DH ≥ 3072, AES-256, SHA-384) stay acceptable on NSS during the transition.
That is an NSS rule, not a post-quantum measure. A quantum computer can break the public-key parameters in that
list. The `nist` and `eo14412` profiles give them no credit.

**Status vocabulary** (`model.py`), worst first:

| Status | Meaning |
|---|---|
| `classically-broken` | It is broken today. This status is for MD5 and SHA-1 signatures, RSA < 2048, DSA-1024, SSLv3, TLS 1.0, TLS 1.1, DES, 3DES, RC4, and SSH group1 and group14-sha1. The floor is P0. For a weak hash, the floor is P2 until triage confirms a security use. |
| `quantum-vulnerable` | A quantum computer can break it with Shor's algorithm. This status is for RSA, DH, ECDH, ECDSA, EdDSA, X25519, X448, classical-only TLS groups, and TLS 1.2 without post-quantum key exchange. |
| `unknown` | Static analysis cannot determine it (encrypted keystores, groups not pinned, cloud policies that hide groups). Put it in the inventory. |
| `pq-prestandard` | Kyber and Dilithium drafts, X25519Kyber768Draft00, sntrup761x25519. Migrate to FIPS 203 or FIPS 204. |
| `pq-safe-not-cnsa` | FIPS 203, FIPS 204 and FIPS 205 algorithms or RFC 10024 hybrids below CNSA parameters. The `nist` profile accepts them. For `cnsa2` they are a gap. |
| `below-cnsa-strength` | AES-128, AES-192, SHA-256, HMAC-SHA1 and ChaCha20 under CNSA 2.0. |
| `pq-safe` | It meets the selected profile. |
| `info` | Inventory only (a cryptography library is present, runtime capability, TLS endpoint list). |

## 3. Deadlines per profile (`risk.deadline_for`)

**`cnsa2`** is for National Security Systems. The source is the NSA CNSA 2.0 FAQ, as PP-26-4956 restates it.
- 2026-12-02: Begin the transition immediately (PP-26-4956).
- **2027-01-01**: New NSS acquisitions must be CNSA 2.0 compliant.
- **2030-12-31**: The phase-out of non-CNSA 2.0 equipment and services is complete. This date applies to
  network-facing key exchange, vendor fixes or hardware fixes, software and firmware signing, and assets.
- **2031-12-31**: CNSA 2.0 algorithms are in use across NSS. This date applies to all other findings.
- The 2022 NSA dates for each category are for reference only. Use them when a contract cites them.
  - software and firmware signing: 2025→2030
  - browsers, servers and cloud: 2025→2033
  - traditional networking: 2026→2030
  - OS: 2027→2033
  - niche equipment: 2030→2033
  - custom and legacy: 2033

**`eo14412`** is for HVAs, high-impact systems and contractors. The source is Executive Order 14412 (2026-06-22).
- 2027-03-19: The CISA guidance on the minimum elements of a CBOM is due. The CycloneDX 1.6 CBOM of the tool is the
  starting point.
- **2030-12-31**: HVAs and high-impact systems use post-quantum key exchange. Contractors use FIPS post-quantum
  cryptography.
- **2031-12-31**: Digital signatures are post-quantum.

**`nist`** is for commercial and general use. The source is NIST IR 8547 (final, 2026-10-27).
- 2024-08-13: NIST published FIPS 203, FIPS 204 and FIPS 205.
- **2030-12-31**: NIST IR 8547 deprecates the public-key algorithms that a quantum computer can break. They are RSA,
  ECDSA, EdDSA, ECDH and DH at 112 bits of security or more (Tables 2 and 4). There is no exception for 128-bit
  sizes. The 2024 draft deprecated only the 112-bit sizes.
- **2035-12-31**: NIST IR 8547 disallows the same algorithms.

In each profile, these findings get a 90-day deadline:
- classically broken items
- private keys in source control
- hand-written ML-KEM or ML-DSA
- `unknown` cryptography

## 4. Protocol facts the probes and rules rely on

- **TLS 1.3 groups (RFC 10024):** The hybrid groups are X25519MLKEM768 `0x11EC`, SecP256r1MLKEM768 `0x11EB` and
  SecP384r1MLKEM1024 `0x11ED`. The pure ML-KEM groups are MLKEM512, MLKEM768 and MLKEM1024. TLS 1.2 has no standard
  post-quantum key exchange.
- **SSH key exchange:** OpenSSH 9.9 added `mlkem768x25519-sha256`, which is the default from version 10.0. Version
  10.1 warns about a key exchange that is not post-quantum. Upstream also has `mlkem768nistp256-sha256`. RFC 10042
  defines `mlkem1024nistp384-sha384`. Upstream OpenSSH does not implement it, and it exists only as a downstream
  distribution patch. `sntrup761x25519-sha512` (RFC 9941) resists a quantum computer, but it is not a NIST or CNSA
  algorithm.
- **SSH authentication:** OpenSSH 10.4 shipped experimental ML-DSA keys under `@openssh.com` names. Version 10.6
  enables the composite `ssh-mldsa44-ed25519` for host keys and user keys (`ssh-keygen -t mldsa44-ed25519`). Version
  10.6p2 adds CA signing. `WarnWeakCrypto` reports classical choices. ML-DSA-44 is post-quantum for NIST, but it is
  below the CNSA parameters.
- **IPsec and IKEv2:** IKEv2 uses the additional key exchanges of RFC 9370 (for example strongSwan
  `ke1_mlkem1024`). IKEv2 cannot fragment IKE_SA_INIT. For this reason, the ML-KEM exchange runs in IKE_INTERMEDIATE
  (RFC 9242). IKEv2 can fragment that exchange (RFC 7383 fragmentation).
- **Web Push:** RFC 8291 payload encryption is ECDH on P-256 with AES-128-GCM. RFC 8292 VAPID keys are ES256.
  - Ciphertexts pass through the push services of the browser vendors. The content key also depends on a 16-byte
    auth secret: `PRK_key = HMAC-SHA-256(auth_secret, ecdh_secret)` (RFC 8291 sections 3.3-3.4).
  - The user agent generates the auth secret and gives it only to the application server over a confidential channel
    (section 2.1). As a result, a break of ECDH alone does not let the push service decrypt a payload. The same is
    true for an attacker who records push traffic. A quantum computer does not change this.
  - For this reason, Web Push alone is not a harvest-now-decrypt-later exposure.
  - The auth secret reaches the server in the subscription request, over the TLS of the application. That TLS is the
    exposure to fix. It usually also carries the credentials of the user.
  - The key exchange is still classical, on a curve that NSA PP-26-4956 names, so it stays in the plan (P1 floor,
    not P0). Secrets in payloads stay a defense-in-depth finding.
  - `draft-thomson-webpush-hpke-00` (individual draft, July 2026) is a proposal to obsolete RFC 8291 with HPKE. It
    makes the MLKEM768-X25519 hybrid mandatory to implement.
  - Until browsers and push services ship it, the fix that an application controls is to put less in the payload.
    For example, send a notification ID that the client resolves over TLS.
- **X.509:** ML-DSA public keys and signatures use the NIST OIDs `2.16.840.1.101.3.4.3.17/18/19` (ML-DSA-44,
  ML-DSA-65 and ML-DSA-87). ML-KEM keys use `2.16.840.1.101.3.4.4.1/2/3`. RFC 9881 defines ML-DSA in X.509. The IETF
  LAMPS profiles cover the rest. Unless you verify the opposite, assume that browsers and the public WebPKI do not
  accept ML-DSA leaf certificates at this time. Action 3 starts in private PKI.

## 5. Library and platform capability (verify before advising — these move fast)

| Platform | First version with standard PQ | Notes |
|---|---|---|
| OpenSSL | 3.5 | ML-KEM, ML-DSA, SLH-DSA and all three hybrid groups. X25519MLKEM768 is in the default group list. |
| BoringSSL, AWS-LC | current | X25519MLKEM768 and ML-KEM. AWS-LC also has ML-DSA. |
| Go | 1.24, 1.26, 1.27 | 1.24: `crypto/mlkem`, X25519MLKEM768 by default. 1.26: SecP256r1MLKEM768 and SecP384r1MLKEM1024. 1.27: `crypto/mldsa`. |
| Java | 24, 27 | JDK 24: ML-KEM and ML-DSA APIs (JEP 496 and JEP 497). JDK 27: hybrid TLS groups (JEP 527). |
| .NET | 10 | `MLKem`, `MLDsa`. They work where the platform cryptography provider supports them. |
| Node.js | 24.7 | ML-KEM and ML-DSA in `node:crypto`. TLS groups come from the bundled OpenSSL. |
| Python | pyca/cryptography 47+ | ML-KEM and ML-DSA on builds with OpenSSL 3.5+ or AWS-LC. The stdlib `ssl` module gets post-quantum groups through the OpenSSL 3.5 defaults. `SSLContext.set_groups()` arrives in Python 3.15. |
| AWS | — | ELB `ELBSecurityPolicy-TLS13-1-3-CNSA2-*` (ML-KEM-1024/P-384) and `*-PQ-*` hybrid policies. KMS `ML_DSA_*` and `ML_KEM_*` key specs. Private CA ML-DSA. |
| GCP | — | Cloud KMS `PQ_SIGN_ML_DSA_*` and `PQ_SIGN_SLH_DSA_*`. Load-balancer SSL policies do not show groups, so probe them. |
| Azure | — | Front Door has a post-quantum TLS policy option. The predefined policies of Application Gateway are classical. |
| PostgreSQL | 18 | `ssl_groups` server setting. |

The rendered plan carries this banner. Keep it.

> *"The snippets follow the vendor documentation as of 2026-12. Before you apply a snippet, confirm the API names and
> the minimum versions in the current documentation."*

## 6. Profiles at a glance

| | `cnsa2` (default) | `eo14412` | `nist` |
|---|---|---|---|
| Who | NSS owners, DoD, DIB on NSS contracts | Federal agencies (HVA or high-impact), contractors | Everyone else |
| ML-KEM-768, X25519MLKEM768 | gap (`pq-safe-not-cnsa`) | ok | ok |
| ML-DSA-65 | gap | ok | ok |
| AES-128, SHA-256 | gap (low weight) | ok | ok |
| Main deadlines | 2030-12-31 and 2031-12-31 | 2030-12-31 key exchange, 2031-12-31 signatures | 2030 deprecated, 2035 disallowed |

## 7. Where the exposure is, and where to look first (facts as of 2026-12)

Use these facts when you triage findings and when you write the narrative. Check the provider facts and the browser
facts again before you quote them.

- **Not affected:** A quantum computer does not break AES-256 encryption (data at rest included) or SHA-2 and SHA-3
  hashing. The exposure is in public-key cryptography, in two places. The first is key exchange, because recorded
  traffic exposes it to harvest-now-decrypt-later. The second is signatures that must stay trustworthy for years.
- **Data at rest:** Ask how the system wraps the data keys. RSA-OAEP, ECIES or asymmetric KMS wrapping is exposed to
  harvest-now-decrypt-later. Symmetric KMS envelope encryption is not. Committed ciphertext (sops, age, Sealed
  Secrets) follows the same rule.
- **TLS behind a CDN:** Client-to-edge hybrid ML-KEM is on by default at Vercel, Cloudflare, Fastly, CloudFront,
  Akamai, Google Cloud Load Balancing and Azure Front Door. Edge-to-origin hybrid ML-KEM is not on in most cases:
  - Cloudflare uses it only when the origin supports it.
  - The Fastly rollout is in progress.
  - CloudFront announced it.
  - Akamai has it off.
  - The Google load balancer covers only the frontend.
  - The Front Door policy does not cover the origin.

  Probe the public hostname to confirm the edge. Then use the effort on the edge-to-origin connection.
- **Web PKI:** No publicly trusted CA issues ML-DSA TLS certificates. CA/B Forum ballot SC-106 is a draft. Chrome
  works toward Merkle Tree Certificates, in phases from 2027. For public certificates, the action is automation
  (ACME), short lifetimes and agility. It is not a campaign to issue the certificates again. Chrome 150 accepts
  ML-DSA trust anchors for private PKI, so private PKI can move to ML-DSA now.
- **Authentication and trust anchors:** This is the work to do now. It covers private CAs, firmware signing and code
  signing, HSM and KMS signing keys, and SSH keys. Short-lived credentials rotate with little effort. Long-lived
  static credentials need an inventory and a plan. OpenSSH 10.6 enables `ssh-mldsa44-ed25519` at the lowest
  preference. The 10.4 names were experimental.
- **Blockchains:** The risk is in exposed public keys (Taproot key-path outputs, reused addresses, account-model
  chains), in dormant coins whose owners cannot migrate, and in the coordination of the change. BIP-360 is now
  "Pay-to-Merkle-Root (P2MR)". It is a merged Draft. It removes the key-path spend and defines no post-quantum
  signature scheme of its own. The Ethereum roadmap is at pq.ethereum.org (planning targets around 2029).
- **HD wallets (BIP-32):** The unit of exposure is the extended public key, not the single address.
  - A non-hardened child key is the parent key plus HMAC-SHA512(chain code, parent public key ‖ index). An xpub is
    exactly that public key and chain code. It holds the public key itself, not a hash of it.
  - If an attacker holds an xpub and breaks its one public key with a quantum computer, the attacker has each
    non-hardened private key below it. This includes addresses that the wallet never spent from.
  - A leaked child private key does the same with no quantum computer. An xpub and one non-hardened child private key
    give the parent private key (BIP-32, "Security").
  - An xpub is not on-chain and is not a receive address. It is at risk only where a copy exists. Xpubs stay for years
    on watch-only servers and payment servers, and in descriptors, PSBTs and backups.
  - Hardened derivation and the seed are not affected. Both put the parent private key through HMAC-SHA512.
  - FIPS 204 and FIPS 205 define no public child derivation. As a result, "derive fresh addresses on a server from an
    xpub" has no standardized post-quantum equivalent. The constructions that exist are research
    (IACR ePrint 2026/380).
  - BIP-360 names extended public keys as one of the ways that public-key data is exposed.
  - These facts were checked on 2026-12-04 against BIP-32, SLIP-132, BIP-360 and the two FIPS texts.
- **Optional external cross-check for a public site:** ismywebsitepostquantum.vercel.app (MIT,
  github.com/rauchg/ismywebsitepostquantum) scores the negotiated group and the certificate chain. It contacts the
  site, so it is a live probe. Ask before you use it, as you do for `probe`.

## 8. Post-quantum authentication in practice (IAB workshop, Prague, October 2026)

These are lessons from the IAB workshop on post-quantum authentication (11-12 October 2026). Two IAB members
summarized them on the IETF blog on 12 November 2026. They are the views of the participants, not IETF consensus. Use
them when you write authentication steps.

- **Definition of done:** Verifiers and trust roots move first. The migration of a trust path is complete when its
  relying parties no longer accept the classical root. The issue of a post-quantum certificate does not make it
  complete.
- **Root rollover:** A cross-signature on a new root is a temporary step, not the end state. Some devices keep one
  root for 20 to 30 years. Give them post-quantum anchors (ML-DSA, or hash-based LMS or XMSS) before they ship.
- **Ask whether the design needs a signature:** If the signer is the only verifier, a MAC or an AEAD is sufficient
  (HMAC-SHA-256, or HMAC-SHA-384 under CNSA 2.0). It needs no post-quantum change. Signatures are for third-party
  verification.
- **Sizes:** An ML-DSA-65 signature is 3,309 bytes. An ML-DSA-44 signature is 2,420 bytes, and an ML-DSA-87
  signature is 4,627 bytes. An Ed25519 signature is 64 bytes. One identity flow grew from about 6.7 KB to 44.5 KB.
  Tokens in cookies (~4 KB), headers and URLs (8-16 KiB limits) fail first.
- **Transport first:** A simulation at the workshop tested DTLS handshakes with post-quantum flights under 3% packet
  loss. DTLS 1.2 handshakes failed much more often than DTLS 1.3 handshakes (16.3% against 0.2%). Move DTLS to 1.3
  before you add post-quantum key shares or certificates.
- **Composites** (draft-ietf-lamps-pq-composite-sigs) protect against a flaw in one of the two algorithms during the
  transition. They do not complete the transition.
- **Firmware:** At least two vendors shipped firmware signing that combines LMS with a classical signature.
- **Agent-written cryptography:** AI coding agents that implement primitives themselves weaken cryptographic agility.
  Write remediation steps that call vetted libraries and KMS or HSM APIs. In reviews, flag hand-written cryptography.
  - Rule `ANY-PQ-HANDWRITTEN` does this for ML-KEM and ML-DSA.
  - The rule matches a source file whose code has the modulus and at least two kinds of lattice arithmetic.
  - The modulus is q = 3329 or 8380417, or a constant such as `KYBER_Q`.
  - The kinds of lattice arithmetic are NTT, Barrett or Montgomery reduction, zetas tables, `poly_` or `polyvec_`
    functions, compress or decompress, and sampling (SampleNTT, ExpandA).
  - The rule skips test paths, test vectors and vendored copies of vetted libraries. These are liboqs, PQClean,
    mlkem-native, BoringSSL, AWS-LC, RustCrypto, libcrux, CIRCL, Bouncy Castle, OpenSSL and others.
  - The status is `unknown`, the floor is P2 and the playbook is `hand-written-pq`.
- **Drafts to watch:** draft-ietf-plants-merkle-tree-certs (Merkle Tree Certificates), draft-celi-wiggers-tls-authkem
  (KEM-based TLS authentication) and draft-ietf-lamps-pq-composite-sigs.

## 9. Structured lattices and algorithm diversity (November 2026)

Sources (read the primary text before you quote it):
- The four Anthropic papers on lattice cryptography (2026-11-30). One of them gives a quantum algorithm for
  Module-LWE and Module-SIS.
- The review of the Cryptography Incident Review Group (CIRG), dated 2026-11-30. CIRG is 21 academic and industry
  cryptographers, in a personal capacity.
- The Cloudflare analysis (2026-12-01).
- The research note of the Cloud Security Alliance (CSA), dated 2026-12-01. It cites the three sources above.

What happened:
- **The result:** The result is a quantum algorithm for Module-LWE and Module-SIS. It is quasi-polynomial in the ring
  degree n when the module rank is fixed. ML-KEM and ML-DSA fix n = 256 and raise the rank to add security. For this
  reason, the standards are far outside the range of the algorithm.
- **The cost:** CIRG calls the cost "galactic". CIRG puts an attack, even on ML-KEM-512 or ML-DSA-44, at much more
  than 2^1000 quantum operations. Cloudflare estimates that an attack needs at least billions of logical qubits.
  Cloudflare expects quantum computers to break RSA and elliptic curves before lattices.
- **Not affected:** The result affects no deployed parameter set, and no patch is necessary. Anthropic found no
  improvement in classical attacks on mainstream lattice schemes. Anthropic also found no quantum improvement against
  unstructured lattices (the basis of FrodoKEM). FN-DSA (Falcon) uses NTRU lattices. The papers and CIRG do not say
  that the algorithm applies to NTRU lattices. CSA groups FN-DSA with the structured lattices as a precaution.
- **Why the result is still important:** It is the second result against lattice cryptography in 2026 that AI found.
  In July, a key-recovery attack on the HAWK-256 challenge parameters decreased the work factor from 2^64 to 2^38.
  The HAWK team then withdrew HAWK from the NIST additional-signature process. Anthropic says that the new results
  decrease its long-term confidence in structured lattices. The KEM and the signature that most deployments adopt
  first are structured lattices.

What the result changes in an audit:
- **Scoring:** The result changes nothing. ML-KEM and ML-DSA stay post-quantum. Never advise the user to pause the
  migration. Much smaller quantum computers can break RSA and elliptic curves. An attacker can record traffic today
  and decrypt it later.
- **"Are we affected?"** List the components in `cbom.cdx.json` whose `pqc-audit:math-family` property contains
  `module-lattice` (ML-KEM, ML-DSA and the hybrids that include them). List the components with `ntru-lattice`
  separately. Then say these three things clearly:
  - No deployed parameter set is affected.
  - This list is what to check again if that changes.
  - Which of the precautions below apply.
- **Precautions, in proportion:**
  - Select the highest level that each application can support (CIRG). That is ML-KEM-1024 and ML-DSA-87 where the
    size budget and the speed budget allow it. ML-KEM-768 is the default that NIST IR 8547 recommends. CNSA 2.0
    already requires ML-KEM-1024 and ML-DSA-87.
  - Long-lived, low-volume signatures (roots of trust, firmware, release signing) can use hash-based signatures.
    The security of hash-based signatures depends only on hash functions. The options are SLH-DSA (FIPS 205), or LMS
    or XMSS (SP 800-208) for firmware. Under CNSA 2.0, roots still need ML-DSA-87, and LMS and XMSS stay the firmware
    algorithms.
  - A hybrid of a classical algorithm and ML-KEM (X25519MLKEM768) protects against a flaw in one of the two halves.
    It does not protect against a quantum break of lattices, because a quantum computer also breaks the classical
    half. A cross-family hybrid such as ML-KEM + HQC does protect against that break.
  - NIST selected HQC in March 2025. A final standard is expected about two years later. To prepare now, carry an
    algorithm identifier in protocols and in stored data. Then you can add a second KEM without a format change.
  - Tag the components, and name an owner who monitors the sources. The `math-family` property of the CBOM is the
    tag. The owner monitors CIRG statements and disclosures from frontier AI labs, together with the NIST and CVE
    feeds.
  - Ask vendors for dated roadmaps that include SLH-DSA and HQC, not only ML-KEM and ML-DSA (section 10).

## 10. Sizes and the checks that catch migrations out

Post-quantum keys, ciphertexts and signatures are larger. The table gives the sizes in bytes. The sources are FIPS
203, 204 and 205, draft FIPS 206, and the HQC specification.

| Algorithm | Public key | Signature or ciphertext |
|---|---|---|
| Ed25519 | 32 | 64 (signature) |
| ECDSA P-256 | 65 (uncompressed) | 64 raw, up to 72 DER (signature) |
| RSA-2048 | 256 (modulus) | 256 (signature) |
| ML-KEM-768 | 1,184 | 1,088 (ciphertext) |
| ML-KEM-1024 | 1,568 | 1,568 (ciphertext) |
| ML-DSA-44 | 1,312 | 2,420 (signature) |
| ML-DSA-65 | 1,952 | 3,309 (signature) |
| ML-DSA-87 | 2,592 | 4,627 (signature) |
| FN-DSA-512 | 897 | 666 (signature) |
| SLH-DSA-SHA2-128s | 32 | 7,856 (signature) |
| SLH-DSA-SHA2-128f | 32 | 17,088 (signature) |
| HQC-128 | 2,249 | 4,433 (ciphertext) |

Base64 adds one third: an ML-DSA-65 key is 2,604 characters and its signature is 4,412 characters. Hex doubles the
bytes.

These checks find the problems that the larger sizes cause in a migration:
- **Storage and fixed-size fields:** Check database columns, protobuf and nanopb fields, 1-byte or 2-byte length
  prefixes (limits of 255 and 65,535 bytes), and fixed buffers. Rule `ANY-PQ-STORAGE` (below) finds the problems in
  schemas.
- **Transport:** A ClientHello with an X25519MLKEM768 key share does not fit in one packet. Some servers and
  middleboxes handled the split incorrectly when browsers turned the key share on. DTLS, IKE and other UDP protocols
  fragment (sections 4 and 8). Tokens in cookies, headers and URLs reach their limits first (section 8).
- **Devices and media:** Check HSM object limits, smart-card memory and embedded memory, QR codes and NFC tags. A QR
  code holds a maximum of 2,953 bytes in binary mode. That is less than one ML-DSA-65 signature.
- **Hard-coding:** Never hard-code algorithm names, key sizes or buffer lengths. Carry an algorithm identifier with
  stored keys and signatures. Take the sizes from the library. Then you can rotate keys and algorithms without new
  hardware.
- **Test these items in staging** with real key sizes and real traffic. Do this before the change goes to production.

Vendor claims:
- "Quantum-proof" or "quantum-safe" is not evidence if the vendor does not name the FIPS algorithm and the parameter
  set (ML-KEM-768 or ML-KEM-1024, ML-DSA-65 or ML-DSA-87, SLH-DSA, LMS or XMSS). Ask which algorithm the product uses
  and on which interfaces. Ask whether the algorithm is on by default.
- "Supports PQC" does not mean "PQC is enabled". Confirm the negotiated group with `probe` and the configured policy
  with `infra`. Do not use the datasheet as evidence.
- Ask for dated roadmaps for ML-KEM, ML-DSA, SLH-DSA and HQC. Ask whether a software update or a firmware update can
  change the algorithms without a hardware refresh. Ask whether the post-quantum module is FIPS 140-3 validated. The
  `asset-vendor` playbook has the questions and a contract clause.
- Quantum key distribution (QKD) is not a substitute for post-quantum cryptography. NSA does not recommend QKD or
  other quantum cryptography for National Security Systems.

Rule `ANY-PQ-STORAGE` finds columns and wire fields that hold a public key or a signature. It reports a field that
cannot hold an ML-DSA-65 key or an ML-DSA-65 signature in its encoding:
- binary types: 1,952 bytes for a key and 3,309 bytes for a signature
- base64 text: 2,604 characters for a key and 4,412 characters for a signature
- a name that says hex: double the bytes

The evidence also gives the ML-DSA-87 sizes for CNSA 2.0.

- **What the rule reads:**
  - SQL DDL in schema files, migrations and strings
  - Liquibase XML
  - Rails, Django, SQLAlchemy and Alembic, Laravel, knex, Sequelize, Ecto, Prisma and GORM
  - JPA, TypeORM and EF Core annotations, and the fluent API of EF Core
  - nanopb `max_size` in `.proto` and `.options` files
- **Which columns:** The rule matches a name that ends in public key, pubkey, verify key, verifying key or signature.
  It ignores an encoding word at the end of the name (pem, der, b64, hex). Fingerprints, hashes, key IDs and
  algorithm names never match. A signature column also needs an asymmetric hint within 12 lines: Ed25519, ECDSA, RSA,
  ML-DSA, X.509, JWS, COSE, WebAuthn or a key column. As a result, the rule does not report webhook HMACs and forum
  signatures.
- **Migrations:** Migrations are history. A current-state source (schema.rb, structure.sql, models, entities,
  schema.prisma, .proto) decides for its column. If there is no such source, the last migration that declares or
  drops the column decides. The rule reads migrations in natural path order (V2 before V10, 1.9.1 before 10.0.0). It
  skips down migrations and Liquibase rollback blocks.
- **Scoring:** The status is `info`, because the finding is not cryptography in use. For this reason, it is not in
  the CBOM or in the readiness score. The engine still scores it as a prerequisite of the migration. The values are
  Q 0.7, no harvest-now-decrypt-later exposure, deadline 2030-12-31 and no floor. The result is P3, and P2 at most.
  Test paths are inactive, and the playbook is `pq-storage`.
- **Limits:**
  - The column name is the resolution key, so columns with the same name in different tables share it.
  - Strings without a size (Rails `t.string`, JPA and TypeORM `@Column` without a length) count as unbounded, although
    JPA makes them VARCHAR(255). Rails and TypeORM on MySQL also make them VARCHAR(255).
  - The rule does not read YAML and JSON Liquibase changelogs.
  - Fixed arrays in code (`uint8_t pk[32]`) are typed to their algorithm. They are out of scope.

## 11. Engineering notes from RFC 9958 (June 2026)

RFC 9958, "Post-Quantum Cryptography for Engineers" (IETF, Informational, June 2026), is IETF consensus on what the
migration changes for engineers. Where RFC 9958 and the IRTF CFRG conflict, RFC 9958 defers to the CFRG. Use it when
you write steps and narratives. It adds these points to the sections above:

- **Symmetric cryptography:**
  - Grover's quadratic speed-up is theoretical. The search must run serially. In parallel, 2^c quantum computers
    shorten it only by a factor of 2^(c/2).
  - Expert consensus is that AES-128 stays secure in practice and that key sizes do not need to double. NIST defines
    its post-quantum security categories against AES-128, AES-192 and AES-256.
  - AES-256 is a compliance requirement (CNSA 2.0, ANSSI).
  - The tool follows this. The `nist` and `eo14412` profiles accept AES-128. The `cnsa2` profile flags it as
    `below-cnsa-strength` at low weight.
- **Migration time ("y" in Mosca's inequality) is longer than a patch cycle:**
  - Most migrations replace some hardware: CPUs with post-quantum acceleration, post-quantum TPMs, TEEs and secure
    enclaves, smart cards and their readers.
  - y also includes integration, testing, auditing, recertification and vendor lead times. It also includes the time
    that regulators need to adopt post-quantum policies.

  For Mosca pressure and difficulty, the tool compares two times and uses the slower one. The first is the estimate
  for the fix type. The second comes from the `upgradeability` of the component: 2 years for `vendor-dependent` or
  `firmware-updatable`, and 4 years for `hardware-fixed`. See `risk-model.md`.
- **Order:** Do key exchange first. Hybrid key exchange is mostly a library change, and harvest-now-decrypt-later
  makes it urgent. Signatures come next. They affect certificates, CAs, certificate management protocols, HSMs and
  trust anchors. Make prototypes early to find those dependencies.
- **A KEM is not Diffie-Hellman:**
  - No post-quantum algorithm does both key exchange and signatures, as RSA and elliptic curves do. Replace each use
    with a KEM or a signature. The function of the use decides which.
  - A KEM exchange is authenticated (which needs a round trip) or non-interactive, but never both. Protocols that
    combine static keys without a round trip need a new design:
    - NaCl and libsodium `crypto_box`
    - Noise patterns with static-static DH
    - X3DH
    - the Auth modes of HPKE, which ML-KEM does not support
    - the static-DH methods of EDHOC

    The `kex-code` playbook lists the options.
  - **Binding:** Pass the shared secret through a KDF together with all the data that the protocol must bind
    (ciphertext, public key, context). The KEM alone gives no source authentication, no replay protection and no
    freshness.
  - Several ciphertexts can encapsulate the same shared secret. With DH, the public key determines the secret. Never
    use a ciphertext as the identity of the secret.
  - Lattice KEMs fail to decrypt with negligible probability. Handle a failure as a fatal transport error. Then run a
    new KEM.
  - **Combiners:** Use a vetted combiner. Examples:
    - concatenation into the TLS 1.3 key schedule
    - a cascaded KDF in IKEv2 (RFC 9370)
    - X-Wing and draft-irtf-cfrg-hybrid-kems

    Plain concatenation is not sufficient in two cases. In the first case, IND-CCA2 must hold against one malicious
    input. In the second case, binding requires the ciphertexts and the public keys to go into the combiner.
- **Signatures:**
  - **Pre-hashing:** ML-DSA, FN-DSA and SLH-DSA hash the message internally with key material. As a result, a
    precomputed hash collision does not give a forgery. Pre-hashing (HashML-DSA, or hashing at the protocol level)
    brings that weakness back. Sign the full message where the application allows it. Use a pre-hash only where HSM
    bandwidth or message size makes it necessary.
  - **FN-DSA side channels:** To resist side channels, signing needs constant-time 64-bit floating point. That
    depends on the platform. ML-DSA is easier to implement. FN-DSA has the smallest total size of key plus signature.
  - **Stateful hash-based signatures** (LMS and HSS, XMSS and XMSS^MT): Two signatures from one state break the key.
    - A 20-year root stays in use longer than its hardware. For this reason, state migration and disaster recovery
      need procedures that never use a state again.
    - The simplest use is a short-lived key with no horizontal scaling. It signs a batch of firmware images, and then
      the owner retires it.
    - These are the LMS sizes with 32-byte hashes (RFC 9958 Table 1). The public key is 56 bytes. The signature is
      1,452 bytes at H=10/W=8, 2,508 bytes at H=10/W=4 and 8,844 bytes at H=10/W=1. Each level of H adds 32 bytes
      (H=20/W=8: 1,772).
  - **More SLH-DSA sizes:**

    | Parameter set | Public key (bytes) | Signature (bytes) |
    |---|---|---|
    | SLH-DSA-192s | 48 | 16,224 |
    | SLH-DSA-192f | 48 | 35,664 |
    | SLH-DSA-256s | 64 | 29,792 |
    | SLH-DSA-256f | 64 | 49,856 |
- **Hybrids:**
  - Hybrid confidentiality holds while at least one component holds. Hybrid authentication gives time if an attacker
    breaks one algorithm.
  - **Never make an existing key a component of a hybrid key.** For example, an {RSA, ML-DSA} key has an RSA key that
    is also in a single-algorithm certificate. An attacker can strip its signatures to RSA-only signatures. Use the
    full hybrid key again, or generate a new key for each component.
  - Prefer explicit composites (named, known-good pairs) to generic composites (any two algorithms).
  - Two separate certificates (RFC 9763) keep tooling simple, but they move the pairing problem into certificate
    management. If relying parties do not enforce the pair, cross-protocol misuse is possible.
  - Some deployments must keep a classical algorithm for compliance (FIPS key derivation under SP 800-56C, PCI DSS).
    A hybrid keeps the classical algorithm and adds post-quantum protection.
- **Jurisdictions:** National choices differ (NIST curves in the US, Brainpool in Germany, national standards in
  China and Russia). Post-quantum cryptography will not unify them. The BSI recommendations differ from the NIST
  recommendations in algorithm profiles. A quantum computer can break each of those classical curves, SM2 and GOST
  included. The scan reports them.
- **Transport and constrained devices:**
  - Larger keys and signatures use more packets. As a result, lossy links lose more handshakes and add latency
    (NIST SP 1800-38C).
  - IKEv2 needs RFC 9242 and RFC 9370, because IKEv2 cannot fragment IKE_SA_INIT.
  - For constrained devices, the cost is energy and fragmentation logic (draft-ietf-pquip-pqc-hsm-constrained).
  - Designs that spread the overhead (draft-ietf-mls-combiner) apply post-quantum updates selectively.
- **Side channels:** There are published power-analysis attacks on lattice implementations. Use only vetted
  implementations that are hardened against side channels, especially in hardware.
- **Primitives that are easy to miss:** These are BBS selective-disclosure signatures, ElGamal and Schnorr. A quantum
  computer can forge BBS signatures, but the proofs that a holder already showed stay private. The tool detects these
  primitives (`ANY-BBS-SIGNATURE`, `*-ELGAMAL`, `C-SECP256K1-SCHNORR`). The CBOM gives `nistQuantumSecurityLevel` 0 to
  each family that a quantum computer can break.
- **Quote numbers with care:** RFC 9958 Table 4 lists the ML-KEM-1024 ciphertext as 1,588 bytes. FIPS 203 and Table 5
  of the same RFC give 1,568 bytes, which is correct.
- **Related RFCs:**
  - RFC 9794: hybrid terminology
  - RFC 9763: related certificates
  - RFC 9881: ML-DSA in X.509
  - RFC 9814: SLH-DSA in CMS
  - RFC 9941: sntrup761x25519-sha512 for SSH
