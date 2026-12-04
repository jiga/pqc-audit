# PQC baseline: NSA PP-26-4956, CNSA 2.0, EO 14412, NIST

Baseline as of **2026-12-03**. The rules engine (`scripts/pqcaudit/rules/algorithms.py`, `risk.py`) encodes exactly
what is below. When a date or parameter here disagrees with a newer primary source, the primary source wins: update
this file and the rule tables together.

## 1. What NSA asked for (Dec 2, 2026)

Sources:
- Press release: *"NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security
  Systems"* — https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/
- Cybersecurity Advisory **PP-26-4956**, *"Immediate Actions to Push Toward Post-Quantum"*. The PDF is hosted on
  media.defense.gov; read the primary text before quoting it.

The advisory gives three steps (**inventory → assess risk → triage and implement**) and six immediate actions.
Every finding and every workstream in the plan maps to one of them.

| # | NSA action | What the tool looks for |
|---|---|---|
| 1 | Inventory cryptography: TLS, IPsec, SSH, PKI/certs, code signing, Wi-Fi, identity, firmware validation. Record owner and patch level. | Everything. The CBOM (`cbom.cdx.json`), unknown or opaque crypto (keystores, encrypted keys) and context coverage. |
| 2 | Move TLS services to **TLS 1.3** with PQ or hybrid key establishment. TLS 1.2 is allowed under CNSA 1.0 only where 1.3 is impossible. | Protocol versions, TLS group lists, cloud TLS policies, and the negotiated group from live probes. |
| 3 | Stand up **PQ CAs / roots of trust**. | CA certificates, private CAs (AWS Private CA, cert-manager issuers), trust stores. |
| 4 | **Replace certificates and re-sign** software and firmware (LMS/XMSS for firmware). | Leaf certificates, ACM/Key Vault/GCP certificates, code- and firmware-signing keys. |
| 5 | **Update products** to enable PQ algorithms and remove non-PQ defaults. | Code APIs, libraries and runtimes, KMS key specs, SSH, IPsec, JWT. |
| 6 | **Isolate and monitor** what can't be upgraded yet. Detect weak crypto in traffic and track it in POA&Ms. | Hardware-fixed or vendor-dependent assets (asset CSV), accepted risks. |

### Primitives the advisory names, and how the tool treats them
The inventory action names DSA, ECDH/ECDSA on curves other than P-384/P-521, EdDSA, deprecated DH groups and
pairing-based cryptography. It cites recent AI-assisted ("Frontier SI") cryptanalysis results that have not been
published. RSA is not on that list, and roots of trust are to use RSA-3072 or P-384 as the base size, with RSA-2048
only for legacy.

Filippo Valsorda's reading of the advisory (https://words.filippo.io/nsa-advisory/, 2026-12-02) is that 256-bit
elliptic curves may be weaker than believed, so they should leave key exchange first. The engine follows that reading:
- Findings on the named primitives carry `extra.nsa_flagged` and are floored at P1. Their key exchange on internet-
  or partner-facing components is floored at P0. See `risk-model.md`.
- RSA-3072+, DH-3072+ and P-384/P-521 are not named, so they keep their normal score. That is not a post-quantum
  bridge: they fall to a quantum computer like every classical public key, NIST IR 8547 (final) deprecates them after
  2030, and the CNSA 1.0 sizes are an NSS rule (`cnsa2`), not general guidance.
- RSA-2048 CA keys are floored at P1.

Priority order the plan follows:
1. Get 256-bit ECC out of **key exchange** now with an ML-KEM hybrid. X25519MLKEM768 is the most widely deployed;
   SecP384r1MLKEM1024 is the CNSA one.
2. **Authentication** next: ML-DSA where the ecosystem allows it, otherwise RSA-3072+/P-384 (the advisory's base
   size, not a quantum-resistant one). RSA-2048 is a legacy fallback. Public WebPKI has no ML-DSA yet, so private PKI
   and SSH come first, and public certificates need automation and short lifetimes (see section 7).
3. Everything else, faster than the original CNSA 2.0 calendar.
4. A rehearsed contingency plan for rotating everything at once if attacks improve faster.

Keep it in proportion. The advisory says to move now. A joint ONCD/NSA/CISA statement (cisa.gov, 2026-12-02) says
the findings affect some cryptography in use but are not an immediate and widespread threat. Neither says RSA or ECC
are broken today, and ordinary vulnerabilities (remote code execution, leaked keys) remain the likelier way in. The
plan doesn't replace patching. On 2026-12-02 Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and
Oracle issued a joint statement backing the US government's call to move to the NIST post-quantum algorithms as soon
as possible. The lattice result of 2026-11-30 (section 9) changes none of this.

### Ciphertext and signing keys in the repository
Secrets committed in encrypted form are harvestable by design: every clone, fork and CI cache keeps the ciphertext,
so classical recipients are an HNDL exposure even after the live secret changes. Rotate the secret first, then
re-encrypt. Facts as of 2026-12-03:
- **age 1.3.0** adds post-quantum recipients: `age1pq1…`, stanza `mlkem768x25519`, tagged variants `mlkem768p256tag`
  and `p256tag`. Generate them with `age-keygen -pq`.
- **sops 3.12.0** supports age PQ recipients.
- **Sealed Secrets** wraps each AES-256-GCM session key with RSA-OAEP (SHA-256, RSA-4096 by default).
- **git-crypt** wraps the repository key to each user's OpenPGP key in `.git-crypt/keys/<name>/<n>/<FPR>.gpg`.
- **OpenPGP**: RFC 9980 assigns PQC algorithm ids 30–36 (ML-KEM + X25519/X448, ML-DSA + Ed25519/Ed448, SLH-DSA).
  GnuPG 2.5.24 accepts them with `--allow-9980`.
- **cosign** keys are ECDSA P-256 (no GA ML-DSA). **minisign / signify** keys are Ed25519.
Rotate release-signing keys into hardware custody first, then to ML-DSA-87 or LMS/XMSS where verifiers support it.

## 2. CNSA 2.0 algorithms (profile `cnsa2`, the default)

| Use | Required | Notes |
|---|---|---|
| Key establishment | **ML-KEM-1024** (FIPS 203) | NSA does not require hybrid. Where hybrid TLS is used, **SecP384r1MLKEM1024** (RFC 10024 codepoint 0x11ED) is the only one of the three RFC 10024 hybrids with CNSA parameters. `MLKEM1024` (pure) also qualifies. |
| Signatures | **ML-DSA-87** (FIPS 204) | ML-DSA-44/65 are NIST PQ-safe but below CNSA parameters. |
| Software / firmware signing | **LMS or XMSS** (single-tree, SP 800-208) | HSS and XMSS^MT (multi-tree) are excluded. ML-DSA-87 is also allowed. |
| Symmetric | **AES-256** | AES-128/192 and ChaCha20 are flagged as `below-cnsa-strength`. |
| Hashing | **SHA-384 / SHA-512** | SHA-256 is allowed only inside LMS/XMSS. SHA-3 is restricted. |
| Not CNSA | SLH-DSA (FIPS 205), FN-DSA (FIPS 206), HQC, X25519MLKEM768, SecP256r1MLKEM768, mlkem768x25519-sha256 (SSH) | Reported as `pq-safe-not-cnsa`: a NIST PQ-safe algorithm that is not at CNSA 2.0 parameters. |

CNSA 1.0 parameters (P-384, RSA ≥ 3072, DH ≥ 3072, AES-256, SHA-384) remain acceptable on NSS during the
transition. That is an NSS rule, not a post-quantum measure: the public-key ones are quantum-vulnerable, and the
`nist` and `eo14412` profiles give them no credit.

**Status vocabulary** (`model.py`), worst first:

| Status | Meaning |
|---|---|
| `classically-broken` | Broken today: MD5/SHA-1 signatures, RSA < 2048, DSA-1024, SSLv3/TLS 1.0/1.1, DES/3DES/RC4, SSH group1/group14-sha1. Floored to P0 (P2 for weak hashes until triage confirms a security use). |
| `quantum-vulnerable` | Shor-breakable: RSA, DH, ECDH, ECDSA, EdDSA, X25519/X448, classical-only TLS groups, TLS 1.2 without PQ. |
| `unknown` | Can't be determined statically (encrypted keystores, groups not pinned, cloud policies that hide groups). Inventory it. |
| `pq-prestandard` | Kyber/Dilithium drafts, X25519Kyber768Draft00, sntrup761x25519. Migrate to FIPS 203/204. |
| `pq-safe-not-cnsa` | FIPS 203/204/205 or RFC 10024 hybrids below CNSA parameters. Fine for `nist`, a gap for `cnsa2`. |
| `below-cnsa-strength` | AES-128/192, SHA-256, HMAC-SHA1, ChaCha20 under CNSA 2.0. |
| `pq-safe` | Meets the selected profile. |
| `info` | Inventory only (crypto library present, runtime capability, TLS endpoint list). |

## 3. Deadlines per profile (`risk.deadline_for`)

**`cnsa2`** (National Security Systems; NSA CNSA 2.0 FAQ, as restated in PP-26-4956):
- 2026-12-02: begin the transition immediately (PP-26-4956).
- **2027-01-01**: new NSS acquisitions must be CNSA 2.0 compliant.
- **2030-12-31**: non-CNSA 2.0 equipment and services phased out. This applies to network-facing key establishment,
  vendor or hardware fixes, software and firmware signing, and assets.
- **2031-12-31**: CNSA 2.0 algorithms in use across NSS. This applies to everything else.
- For reference only, NSA's 2022 per-category dates were software/firmware signing 2025→2030, browsers/servers/cloud
  2025→2033, traditional networking 2026→2030, OS 2027→2033, niche equipment 2030→2033 and custom/legacy 2033.
  Use them when a contract cites them.

**`eo14412`** (Executive Order 14412, 2026-06-22; HVAs, high-impact systems, contractors):
- 2027-03-19: CISA CBOM minimum-elements guidance due. The tool's CycloneDX 1.6 CBOM is the starting point.
- **2030-12-31**: PQC key establishment on HVAs and high-impact systems. Contractors use FIPS PQC.
- **2031-12-31**: PQC digital signatures.

**`nist`** (commercial / general; NIST IR 8547, final 2026-10-27):
- 2024-08-13: FIPS 203/204/205 published.
- **2030-12-31**: quantum-vulnerable public key deprecated: RSA, ECDSA, EdDSA, ECDH and DH at 112 bits of security
  or more (Tables 2 and 4). There is no 128-bit carve-out; the 2024 draft deprecated only the 112-bit sizes.
- **2035-12-31**: the same algorithms disallowed.

Classically broken items, private keys in source control, hand-written ML-KEM / ML-DSA and `unknown` crypto get a
90-day deadline under every profile.

## 4. Protocol facts the probes and rules rely on

- **TLS 1.3 groups (RFC 10024):** X25519MLKEM768 `0x11EC`, SecP256r1MLKEM768 `0x11EB`, SecP384r1MLKEM1024 `0x11ED`;
  pure ML-KEM groups MLKEM512/768/1024. TLS 1.2 has no standard PQ key exchange.
- **SSH key exchange:** OpenSSH 9.9 added `mlkem768x25519-sha256`, which is the default from 10.0. 10.1 warns on
  non-PQ key exchange. Upstream also has `mlkem768nistp256-sha256`. RFC 10042 defines `mlkem1024nistp384-sha384`; upstream
  OpenSSH does not implement it, and it exists only as a downstream distribution patch. `sntrup761x25519-sha512`
  (RFC 9941) is quantum-resistant but not NIST or CNSA.
- **SSH authentication:** OpenSSH 10.4 shipped experimental ML-DSA keys under `@openssh.com` names. 10.6 enables the
  composite `ssh-mldsa44-ed25519` for host and user keys (`ssh-keygen -t mldsa44-ed25519`). 10.6p2 adds CA signing.
  `WarnWeakCrypto` reports classical choices. ML-DSA-44 is NIST PQ-safe, below CNSA parameters.
- **IPsec / IKEv2:** RFC 9370 additional key exchanges (e.g. strongSwan `ke1_mlkem1024`). IKE_SA_INIT cannot be
  fragmented, so the ML-KEM exchange runs in IKE_INTERMEDIATE (RFC 9242), which can (RFC 7383 fragmentation).
- **Web Push:** RFC 8291 payload encryption is ECDH on P-256 with AES-128-GCM, and RFC 8292 VAPID keys are ES256.
  Ciphertexts pass through the browser vendors' push services, but the content key also depends on a 16-byte auth
  secret: `PRK_key = HMAC-SHA-256(auth_secret, ecdh_secret)` (RFC 8291 sections 3.3-3.4). The user agent generates
  it and gives it only to the application server over a confidential channel (section 2.1), so the push service, or
  anyone recording push traffic, cannot decrypt a payload by breaking ECDH alone, quantum or not. Web Push is
  therefore not a harvest-now-decrypt-later exposure on its own. The auth secret reaches the server in the
  subscription request, over the application's own TLS, which is the exposure to fix (and usually carries the
  user's credentials anyway). The key exchange is still classical, on a curve NSA PP-26-4956 names, so it stays in
  the plan (P1 floor, not P0), and secrets in payloads remain a defence-in-depth finding.
  `draft-thomson-webpush-hpke-00` (individual draft, July 2026) would obsolete RFC 8291 with HPKE and makes the
  MLKEM768-X25519 hybrid mandatory to implement. Until browsers and push services ship it, the fix within an
  application's control is to put less in the payload (e.g. a notification ID that the client resolves over TLS).
- **X.509:** ML-DSA public keys and signatures use the NIST OIDs `2.16.840.1.101.3.4.3.17/18/19` (ML-DSA-44/65/87),
  and ML-KEM keys use `2.16.840.1.101.3.4.4.1/2/3`. RFC 9881 defines ML-DSA in X.509, and the IETF LAMPS profiles
  cover the rest. Treat browser and public WebPKI acceptance of ML-DSA leaf certificates
  as not yet available unless you verify it. Private PKI is where action 3 starts.

## 5. Library and platform capability (verify before advising — these move fast)

| Platform | First version with standard PQ | Notes |
|---|---|---|
| OpenSSL | 3.5 | ML-KEM/ML-DSA/SLH-DSA and all three hybrid groups. X25519MLKEM768 is in the default group list. |
| BoringSSL / AWS-LC | current | X25519MLKEM768 and ML-KEM. AWS-LC also has ML-DSA. |
| Go | 1.24 / 1.26 / 1.27 | 1.24: `crypto/mlkem`, X25519MLKEM768 default. 1.26: SecP256r1MLKEM768 and SecP384r1MLKEM1024. 1.27: `crypto/mldsa`. |
| Java | 24 / 27 | JDK 24: ML-KEM and ML-DSA APIs (JEP 496/497). JDK 27: hybrid TLS groups (JEP 527). |
| .NET | 10 | `MLKem`, `MLDsa`. Works where the platform crypto provider supports them. |
| Node.js | 24.7 | ML-KEM/ML-DSA in `node:crypto`. TLS groups come from the bundled OpenSSL. |
| Python | pyca/cryptography 47+ | ML-KEM/ML-DSA on OpenSSL 3.5+ / AWS-LC builds. The stdlib `ssl` module gets PQ groups through OpenSSL 3.5 defaults; `SSLContext.set_groups()` arrives in Python 3.15. |
| AWS | — | ELB `ELBSecurityPolicy-TLS13-1-3-CNSA2-*` (ML-KEM-1024/P-384) and `*-PQ-*` hybrid policies. KMS `ML_DSA_*` and `ML_KEM_*` key specs. Private CA ML-DSA. |
| GCP | — | Cloud KMS `PQ_SIGN_ML_DSA_*` / `PQ_SIGN_SLH_DSA_*`. Load-balancer SSL policies don't expose groups, so probe them. |
| Azure | — | Front Door has a PQ TLS policy option. Application Gateway predefined policies are classical. |
| PostgreSQL | 18 | `ssl_groups` server setting. |

The rendered plan carries the banner *"Snippets reflect vendor docs as of 2026-12; confirm API names and minimum
versions against current documentation before applying."* Keep it.

## 6. Profiles at a glance

| | `cnsa2` (default) | `eo14412` | `nist` |
|---|---|---|---|
| Who | NSS owners, DoD, DIB on NSS contracts | Federal agencies (HVA / high-impact), contractors | Everyone else |
| ML-KEM-768 / X25519MLKEM768 | gap (`pq-safe-not-cnsa`) | ok | ok |
| ML-DSA-65 | gap | ok | ok |
| AES-128 / SHA-256 | gap (low weight) | ok | ok |
| Key deadline | 2030-12-31 / 2031-12-31 | 2030-12-31 KE / 2031-12-31 sig | 2030 deprecated / 2035 disallowed |

## 7. Where the exposure is, and where to look first (facts as of 2026-12)

Use these when triaging and when writing the narrative. Re-check the provider and browser facts before quoting them.

- **Not affected:** AES-256 encryption (data at rest included) and SHA-2/SHA-3 hashing. The exposure is public-key
  cryptography: key exchange, which recorded traffic exposes to harvest-now-decrypt-later, and signatures that must
  stay trustworthy for years.
- **Data at rest:** ask how the data keys are wrapped. RSA-OAEP, ECIES or asymmetric KMS wrapping is harvestable;
  symmetric KMS envelope encryption is not. Committed ciphertext (sops, age, Sealed Secrets) follows the same rule.
- **TLS behind a CDN:** client-to-edge hybrid ML-KEM is on by default at Vercel, Cloudflare, Fastly, CloudFront,
  Akamai, Google Cloud Load Balancing and Azure Front Door. Edge-to-origin mostly is not: Cloudflare uses it only
  when the origin supports it, Fastly is rolling it out, CloudFront has announced it, Akamai has it off, Google's load
  balancer covers the frontend only, and the Front Door policy does not cover the origin. Probe the public hostname
  to confirm the edge, then spend the effort on the origin leg.
- **Web PKI:** no publicly trusted CA issues ML-DSA TLS certificates (CA/B Forum ballot SC-106 is a draft; Chrome is
  pursuing Merkle Tree Certificates, phased from 2027). For public certificates the action is automation (ACME),
  short lifetimes and agility, not a re-issue campaign. Chrome 150 accepts ML-DSA trust anchors for private PKI, so
  private PKI can move to ML-DSA now.
- **Authentication and trust anchors are the "now" problem:** private CAs, firmware and code signing, HSM/KMS signing
  keys and SSH keys. Short-lived credentials rotate with little effort; long-lived static ones need an inventory and a
  plan. OpenSSH 10.6 enables `ssh-mldsa44-ed25519` at the lowest preference; the 10.4 names were experimental.
- **Blockchains:** the risk sits in exposed public keys (Taproot key-path outputs, reused addresses, account-model
  chains), in dormant coins whose owners cannot migrate, and in coordinating the change. BIP-360 is now
  "Pay-to-Merkle-Root (P2MR)", a merged Draft that removes the key-path spend and defines no post-quantum signature
  scheme of its own. Ethereum's roadmap is at pq.ethereum.org (planning targets around 2029).
- **HD wallets (BIP-32):** the unit of exposure is the extended public key, not the single address. A non-hardened
  child key is the parent key plus HMAC-SHA512(chain code, parent public key ‖ index), and an xpub is exactly that
  public key and chain code. So an xpub and one broken key under it (the xpub's own, or any child whose key is on
  chain) give every non-hardened private key below, including addresses never spent from. Xpubs sit on watch-only
  and payment servers, in descriptors, PSBTs and backups, for years. Hardened derivation and the seed hold: both put
  the parent private key through HMAC-SHA512. FIPS 204 and FIPS 205 define no public child derivation, so "derive
  fresh addresses on a server from an xpub" has no standardised post-quantum equivalent; constructions are research
  (IACR ePrint 2026/380). BIP-360 names extended public keys among the ways public-key data is exposed. Checked
  2026-12-04 against BIP-32, SLIP-132, BIP-360 and the two FIPS texts.
- **Optional external cross-check** for a public site: ismywebsitepostquantum.vercel.app (MIT,
  github.com/rauchg/ismywebsitepostquantum) scores the negotiated group and the certificate chain. It contacts the
  site, so it is a live probe: ask before using it, as with `probe`.

## 8. Post-quantum authentication in practice (IAB workshop, Prague, October 2026)

Lessons from the IAB workshop on post-quantum authentication (11-12 October 2026), as summarised by two IAB members
on the IETF blog on 12 November 2026. They are the participants' views, not IETF consensus. Use them when writing
authentication steps.

- **Definition of done:** verifiers and trust roots move first. A trust path has migrated when its relying parties no
  longer accept the classical root, not when a post-quantum certificate has been issued.
- **Root rollover:** cross-signing a new root is a bridge, not the end state. Some devices keep one root for 20 to 30
  years. Give them post-quantum anchors (ML-DSA, or hash-based LMS/XMSS) before they ship.
- **Ask whether a signature is needed:** where the signer is the only verifier, a MAC or AEAD (HMAC-SHA-256, or
  HMAC-SHA-384 under CNSA 2.0) does the job with no post-quantum change. Signatures are for third-party verification.
- **Sizes:** an ML-DSA-65 signature is 3,309 bytes (ML-DSA-44: 2,420; ML-DSA-87: 4,627) against 64 for Ed25519. One
  identity flow grew from about 6.7 KB to 44.5 KB. Tokens in cookies (~4 KB), headers and URLs (8-16 KiB limits) are
  the first to break.
- **Transport first:** a simulation shown at the workshop had DTLS 1.2 handshakes with post-quantum flights failing
  far more often under 3% packet loss than DTLS 1.3 (16.3% against 0.2%). Move DTLS to 1.3 before adding post-quantum
  key shares or certificates.
- **Composites** (draft-ietf-lamps-pq-composite-sigs) hedge against a flaw in either algorithm during the transition;
  they do not finish it.
- **Firmware:** LMS combined with a classical signature has shipped in firmware signing from at least two vendors.
- **Agent-written cryptography:** AI coding agents that implement primitives themselves undermine crypto agility.
  Remediation steps should call vetted libraries and KMS/HSM APIs, and reviews should flag hand-written cryptography.
  Rule `ANY-PQ-HANDWRITTEN` does this for ML-KEM and ML-DSA. It fires on a source file whose code has the modulus
  (q = 3329 or 8380417, or a constant such as `KYBER_Q`) and at least two kinds of lattice arithmetic: NTT,
  Barrett/Montgomery reduction, zetas tables, `poly_`/`polyvec_` functions, compress/decompress or sampling
  (SampleNTT, ExpandA). It skips test paths, test vectors and vendored copies of vetted libraries (liboqs, PQClean,
  mlkem-native, BoringSSL, AWS-LC, RustCrypto, libcrux, CIRCL, Bouncy Castle, OpenSSL and others). Status `unknown`,
  floored at P2, playbook `hand-written-pq`.
- **Drafts to watch:** draft-ietf-plants-merkle-tree-certs (Merkle Tree Certificates), draft-celi-wiggers-tls-authkem
  (KEM-based TLS authentication), draft-ietf-lamps-pq-composite-sigs.

## 9. Structured lattices and algorithm diversity (November 2026)

Sources (read the primary text before quoting):
- Anthropic's four papers on lattice cryptography (2026-11-30), one of them a quantum algorithm for Module-LWE and
  Module-SIS.
- The Cryptography Incident Review Group (CIRG): 21 academic and industry cryptographers, in a personal capacity.
  Its review is dated 2026-11-30.
- Cloudflare's analysis (2026-12-01).
- Cloud Security Alliance research note (2026-12-01), which cites the three above.

What happened:
- **The result:** a quantum algorithm for Module-LWE and Module-SIS, quasi-polynomial in the ring degree n when the
  module rank is fixed. ML-KEM and ML-DSA fix n = 256 and add security by raising the rank, so the standards sit far
  outside its reach. CIRG calls the cost "galactic" and puts an attack on even ML-KEM-512 or ML-DSA-44 well beyond
  2^1000 quantum operations. Cloudflare estimates at least billions of logical qubits, and expects quantum computers
  to break RSA and elliptic curves before lattices.
- **Not affected:** no deployed parameter set, and no patch is needed. Anthropic found no improvement in classical
  attacks on mainstream lattice schemes and no quantum improvement against unstructured lattices (the basis of
  FrodoKEM). FN-DSA (Falcon) uses NTRU lattices. Neither the papers nor CIRG say the algorithm applies to them; CSA
  groups FN-DSA with the structured lattices as a precaution.
- **Why it still matters:** it is the second AI-found result against lattice cryptography in 2026. In July a
  key-recovery attack on the HAWK-256 challenge parameters (work factor 2^64 down to 2^38) led its team to withdraw
  HAWK from NIST's additional-signature process. Anthropic says the new results lower its long-term confidence in
  structured lattices. The KEM and the signature most deployments adopt first are both structured lattices.

What it changes in an audit:
- **Scoring: nothing.** ML-KEM and ML-DSA stay post-quantum. Never advise pausing the migration: RSA and elliptic
  curves fall to far smaller quantum computers, and traffic recorded today is already harvestable.
- **"Are we affected?"** List the components in `cbom.cdx.json` whose `pqc-audit:math-family` property contains
  `module-lattice` (ML-KEM, ML-DSA and the hybrids that include them), and separately those with `ntru-lattice`. Say
  plainly that no deployed parameter set is affected, that this list is what to re-check if that changes, and which
  hedges below apply.
- **Hedges, in proportion:**
  - Choose the highest level each application can support (CIRG): ML-KEM-1024 and ML-DSA-87 where the size and speed
    budget allows. ML-KEM-768 is NIST IR 8547's recommended default; CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87
    anyway.
  - Long-lived, low-volume signatures (roots of trust, firmware, release signing) can use hash-based signatures,
    whose security rests on hash functions alone: SLH-DSA (FIPS 205), or LMS/XMSS (SP 800-208) for firmware. Under
    CNSA 2.0, roots still need ML-DSA-87, and LMS/XMSS remain the firmware algorithms.
  - A classical + ML-KEM hybrid (X25519MLKEM768) guards against a flaw in either half, but not against a quantum break
    of lattices: the classical half falls to a quantum computer too. A cross-family hybrid such as ML-KEM + HQC
    would. NIST selected HQC in March 2025, with a final standard expected about two years later. Prepare now by
    carrying an algorithm identifier in protocols and stored data, so a second KEM can be added without a format
    change.
  - Tag and monitor. The CBOM's `math-family` property is the tag. Name an owner who watches CIRG statements and
    frontier-AI-lab disclosures alongside the NIST and CVE feeds.
  - Ask vendors for dated roadmaps that include SLH-DSA and HQC, not only ML-KEM and ML-DSA (section 10).

## 10. Sizes and the checks that catch migrations out

Post-quantum keys, ciphertexts and signatures are larger (bytes; FIPS 203, 204 and 205, draft FIPS 206, and the HQC
specification):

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

Base64 adds a third (an ML-DSA-65 key is 2,604 characters, its signature 4,412) and hex doubles the bytes.

The checks that catch migrations out:
- **Storage and fixed-size fields:** database columns, protobuf/nanopb fields, 1- or 2-byte length prefixes (limits
  of 255 and 65,535 bytes), fixed buffers. Rule `ANY-PQ-STORAGE` (below) finds the schema side.
- **Transport:** a ClientHello with an X25519MLKEM768 key share no longer fits in one packet, and some servers and
  middleboxes mishandled the split when browsers turned it on. DTLS, IKE and other UDP protocols fragment (section 8).
  Tokens in cookies, headers and URLs hit their limits first (section 8).
- **Devices and media:** HSM object limits, smart-card and embedded memory, QR codes (at most 2,953 bytes in binary
  mode, less than one ML-DSA-65 signature), NFC tags.
- **Hard-coding:** never hard-code algorithm names, key sizes or buffer lengths. Carry an algorithm identifier with
  stored keys and signatures and take sizes from the library, so keys and algorithms can be rotated without new
  hardware.
- **Test the boring stuff** in staging with real key sizes and real traffic before production does it for you.

Vendor claims:
- "Quantum-proof" or "quantum-safe" without the FIPS algorithm and parameter set (ML-KEM-768/1024, ML-DSA-65/87,
  SLH-DSA, LMS/XMSS) is not evidence. Ask which algorithm, on which interfaces, and whether it is on by default.
- "Supports PQC" is not "PQC is enabled". Confirm the negotiated group with `probe` and the configured policy with
  `infra`, not the datasheet.
- Ask for dated roadmaps for ML-KEM, ML-DSA, SLH-DSA and HQC. Ask whether algorithms can change by software or
  firmware update, without a hardware refresh, and whether the post-quantum module is FIPS 140-3 validated. The
  `asset-vendor` playbook has the questions and a contract clause.
- Quantum key distribution is not a substitute for PQC: NSA does not recommend QKD or other quantum cryptography for
  National Security Systems.

Rule `ANY-PQ-STORAGE` finds columns and wire fields that hold a public key or signature and cannot hold an ML-DSA-65
one in their encoding: 1,952 bytes for a key and 3,309 for a signature in binary types, 2,604 and 4,412 characters in
base64 text, and double the bytes when the name says hex. The evidence also gives the ML-DSA-87 sizes for CNSA 2.0.
- **What it reads:**
  - SQL DDL in schema files, migrations and strings;
  - Liquibase XML;
  - Rails, Django, SQLAlchemy/Alembic, Laravel, knex, Sequelize, Ecto, Prisma and GORM;
  - JPA, TypeORM and EF Core annotations, and EF Core's fluent API;
  - nanopb `max_size` in `.proto` and `.options` files.
- **Which columns:** names ending in public key, pubkey, verify(ing) key or signature, after any trailing encoding
  word (pem, der, b64, hex). Fingerprints, hashes, key IDs and algorithm names never match. A signature column also
  needs an asymmetric hint within 12 lines (Ed25519, ECDSA, RSA, ML-DSA, X.509, JWS, COSE, WebAuthn, a key column), so
  webhook HMACs and forum signatures stay quiet.
- **Migrations:** migrations are history. A current-state source (schema.rb, structure.sql, models, entities,
  schema.prisma, .proto) decides for its column. Otherwise the last migration that declares or drops the column
  decides, in natural path order (V2 before V10, 1.9.1 before 10.0.0). Down migrations and Liquibase rollback blocks
  are skipped.
- **Scoring:** status `info`, because it is not cryptography in use, so it stays out of the CBOM and readiness. It is
  still scored as a prerequisite of the migration: Q 0.7, not HNDL-exposed, deadline 2030-12-31, no floor, so P3 and
  at most P2. Test paths are inactive. Playbook `pq-storage`.
- **Limits:** the column name is the resolution key, so same-named columns in different tables share it. Unsized
  strings (Rails `t.string`, JPA and TypeORM `@Column` without a length) count as unbounded, although JPA, and
  Rails or TypeORM on MySQL, make them VARCHAR(255). YAML and JSON Liquibase changelogs are not read. Fixed arrays in code (`uint8_t pk[32]`) are typed
  to their algorithm and out of scope.

## 11. Engineering notes from RFC 9958 (June 2026)

RFC 9958, "Post-Quantum Cryptography for Engineers" (IETF, Informational, June 2026), is IETF consensus on what the
migration changes for engineers. It defers to the IRTF CFRG where the two conflict. Use it when writing steps and
narratives. What it adds to the sections above:

- **Symmetric cryptography:** Grover's quadratic speed-up is theoretical. The search must run serially: 2^c quantum
  computers in parallel shorten it only by a factor of 2^(c/2). Expert consensus is that AES-128 stays secure in
  practice and key sizes need not double. NIST defines its post-quantum security categories against AES-128/192/256.
  AES-256 is a compliance requirement (CNSA 2.0, ANSSI). The tool follows this: `nist` and `eo14412` accept AES-128,
  and `cnsa2` flags it `below-cnsa-strength` at low weight.
- **Migration time ("y" in Mosca) is longer than a patch cycle:**
  - most migrations replace some hardware: CPUs with PQC acceleration, PQC TPMs, TEEs and secure enclaves, smart
    cards and their readers;
  - y also covers integration, testing, auditing, recertification, vendor lead times and regulators adopting PQC
    policies.

  The tool takes the slower of the fix type's estimate and the component's `upgradeability` (`vendor-dependent` or
  `firmware-updatable`: 2 years; `hardware-fixed`: 4 years) for Mosca pressure and difficulty. See
  `risk-model.md`.
- **Order:** key exchange first. Hybrid key exchange is mostly a library change, and harvest-now-decrypt-later makes
  it urgent. Signatures come next: they reach certificates, CAs, certificate management protocols, HSMs and trust
  anchors. Prototype them early to find those dependencies.
- **A KEM is not Diffie-Hellman:**
  - No post-quantum algorithm does both key establishment and signatures, as RSA and elliptic curves do. Replace each
    use with a KEM or a signature, by what it does.
  - A KEM exchange is authenticated (which needs a round trip) or non-interactive, never both. Protocols that combine
    static keys without a round trip need a redesign:
    - NaCl/libsodium `crypto_box`;
    - Noise patterns with static-static DH;
    - X3DH;
    - HPKE's Auth modes, which ML-KEM does not support;
    - EDHOC's static-DH methods.

    The `kex-code` playbook lists the options.
  - **Binding:** pass the shared secret through a KDF with everything the protocol must bind (ciphertext, public
    key, context). The KEM alone gives no source authentication, replay protection or freshness.
  - Several ciphertexts can encapsulate the same shared secret. With DH, the public key determines the secret. Never
    treat a ciphertext as the secret's identity.
  - Lattice KEMs fail to decrypt with negligible probability. Handle a failure like a fatal transport error: run a
    fresh KEM.
  - **Combiners:** use a vetted one. Examples:
    - concatenation into the TLS 1.3 key schedule;
    - a cascaded KDF in IKEv2 (RFC 9370);
    - X-Wing and draft-irtf-cfrg-hybrid-kems.

    Plain concatenation is not enough where IND-CCA2 must survive one malicious input, or where binding requires the
    ciphertexts and public keys to go into the combiner.
- **Signatures:**
  - **Pre-hashing:** ML-DSA, FN-DSA and SLH-DSA hash the message internally with key material, so a precomputed hash
    collision does not yield a forgery. Pre-hashing (HashML-DSA, or hashing at the protocol level) brings that
    weakness back. Sign the full message where the application allows; pre-hash only where HSM bandwidth or message
    size forces it.
  - **FN-DSA side channels:** signing needs constant-time 64-bit floating point to resist side channels, and that
    depends on the platform. ML-DSA is easier to implement; FN-DSA has the smallest key plus signature.
  - **Stateful hash-based signatures** (LMS/HSS, XMSS/XMSS^MT): signing twice from one state breaks the key.
    - A 20-year root outlives its hardware, so state migration and disaster recovery need procedures that never
      reuse state.
    - The simplest use is a short-lived key that signs a batch of firmware images and is then retired, with no
      horizontal scaling.
    - LMS sizes with 32-byte hashes (RFC 9958 Table 1): public key 56 bytes. Signature 1,452 bytes at H=10/W=8,
      2,508 at H=10/W=4 and 8,844 at H=10/W=1; each level of H adds 32 bytes (H=20/W=8: 1,772).
  - **More SLH-DSA sizes:**

    | Parameter set | Public key (bytes) | Signature (bytes) |
    |---|---|---|
    | SLH-DSA-192s | 48 | 16,224 |
    | SLH-DSA-192f | 48 | 35,664 |
    | SLH-DSA-256s | 64 | 29,792 |
    | SLH-DSA-256f | 64 | 49,856 |
- **Hybrids:**
  - Hybrid confidentiality holds while either component holds. Hybrid authentication buys time if one algorithm falls.
  - **Never make an existing key a component of a hybrid key.** Take an {RSA, ML-DSA} key whose RSA key also sits in
    a single-algorithm certificate: its signatures can be stripped to RSA-only ones. Reuse the whole hybrid key, or
    generate every component fresh.
  - Prefer explicit composites (named, known-good pairs) to generic ones (any two algorithms).
  - Two separate certificates (RFC 9763) keep tooling simple, but move the pairing problem into certificate
    management. Unless relying parties enforce the pair, they allow cross-protocol misuse.
  - Some deployments must keep a classical algorithm for compliance (FIPS key derivation under SP 800-56C, PCI DSS).
    A hybrid keeps it while adding post-quantum protection.
- **Jurisdictions:** national choices differ (NIST curves in the US, Brainpool in Germany, national standards in China
  and Russia), and post-quantum cryptography will not unify them. BSI's recommendations differ from NIST's in
  algorithm profiles. Every one of those classical curves, SM2 and GOST included, is quantum-vulnerable, and the scan
  reports them.
- **Transport and constrained devices:**
  - Larger keys and signatures span more packets, so lossy links lose more handshakes and add latency (NIST SP
    1800-38C).
  - IKEv2 needs RFC 9242 and RFC 9370 because IKE_SA_INIT cannot be fragmented.
  - Constrained devices pay in energy and fragmentation logic (draft-ietf-pquip-pqc-hsm-constrained).
  - Overhead-spreading designs (draft-ietf-mls-combiner) apply post-quantum updates selectively.
- **Side channels:** power-analysis attacks on lattice implementations have been published. Keep to vetted,
  side-channel-hardened implementations, especially in hardware.
- **Primitives easy to miss:** BBS selective-disclosure signatures (a quantum computer forges them, but the privacy of
  proofs already shown holds), ElGamal and Schnorr. The tool detects them (`ANY-BBS-SIGNATURE`, `*-ELGAMAL`,
  `C-SECP256K1-SCHNORR`). The CBOM gives every quantum-vulnerable family `nistQuantumSecurityLevel` 0.
- **Quote numbers carefully:** RFC 9958 Table 4 lists the ML-KEM-1024 ciphertext as 1,588 bytes. FIPS 203 and the
  RFC's own Table 5 give 1,568, which is correct.
- **Related RFCs:**
  - RFC 9794: hybrid terminology;
  - RFC 9763: related certificates;
  - RFC 9881: ML-DSA in X.509;
  - RFC 9814: SLH-DSA in CMS;
  - RFC 9941: sntrup761x25519-sha512 for SSH.
