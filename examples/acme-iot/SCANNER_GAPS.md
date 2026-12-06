# Embedded scanner coverage

This document describes the scanner in engine version 1.2.0. The fleet uses synthetic source, declared assets, and
explicit deployment assumptions. The scanner does not inspect a deployed device. The source scan reads 16 files and
returns nine findings with no errors. The optional CMake target needs a compatible local SDK. The audit checks do not
compile the SDK or execute device cryptography.

The nine findings are these:

- Three ECDH key exchange calls.
- Four ECDSA signature calls through Mbed TLS, wolfCrypt and PSA.
- One RSA signature check through the generic Mbed TLS public-key API.
- One MCUboot setting that selects RSA image signatures.

## Source evidence and declared assets

The files below are relative to [`inputs/repo`](inputs/repo/). The `C-` rules identify selected Mbed TLS, PSA and
wolfCrypt calls. `CFG-MCUBOOT-SIGNATURE` identifies the MCUboot signature setting. `ASSET-CRYPTO` identifies rows from
[`inputs/assets.csv`](inputs/assets.csv). An asset row records a supplied fact, not a source discovery.

| Input | Current result | Limit |
|---|---|---|
| `firmware/telemetry/key_exchange.c` | `C-MBEDTLS`, ECDH, `key-establishment` | The source shows a classical key exchange operation. It does not prove an active TLS configuration. |
| `firmware/legacy/key_exchange.c` | `C-MBEDTLS`, ECDH, `key-establishment` | The hardware replacement requirement comes from context. The scanner cannot derive it from the call. |
| `modules/radio/reference_key_exchange.c` | `C-MBEDTLS`, ECDH, `key-establishment` | This synthetic source excerpt supplies visibility into the fictional module. A module binary alone does not supply that visibility. |
| `firmware/ota/verify_update.c` | `C-MBEDTLS`, ECDSA, `authentication`, `sig-code` | The scanner identifies the primitive. It does not infer the firmware trust role. |
| `firmware/ota/wolfcrypt_verify.c` | `C-WOLFSSL`, ECDSA, `authentication`, `sig-code` | This port has the same limit as the Mbed TLS OTA verifier. |
| `firmware/identity/sign_challenge.c` | `C-MBEDTLS`, ECDSA, `authentication`, `sig-code` | The scanner does not prove key custody, device enrollment, or certificate rotation. |
| `firmware/identity/psa_verify.c` | `C-PSA-SIGN`, ECDSA, `authentication`, `sig-code` | The rule reads the algorithm macro in the second argument on the same line. A variable algorithm gives no finding. |
| `firmware/boot/verify_image.c` | `C-MBEDTLS-PK`, RSA, `authentication`, `sig-code`, medium confidence | The function names `MBEDTLS_PK_RSA`, so the finding uses RSA. The scanner does not follow the key from the caller. |
| `firmware/boot/mcuboot.conf` | `CFG-MCUBOOT-SIGNATURE`, RSA, `firmware-signing` | The file does not set the RSA length. The finding records no key size and states the MCUboot default of 2048. |
| `firmware/config/mbedtls_config.h` | No finding from the Mbed TLS feature definitions | A build feature definition does not become a protocol or capability finding. |
| `firmware/config/tls_profile.c` | No finding from the Mbed TLS TLS configuration APIs | Cipher suites, protocol limits, and group choices require manual review. |
| `CMakeLists.txt` | No dependency finding for Mbed TLS | The manifest scanner does not parse CMake dependencies. |
| `modules/radio/host_commands.c` | No finding from the module AT commands | The fictional command interface does not expose the implementation, negotiated parameters, or vendor roadmap. |
| `boards/legacy_l0.ld` | No finding from RAM or flash limits | The scanner does not estimate post-quantum memory, image size, latency, or energy needs. |

The ECDH call sites do not name a curve on the matched line. Their findings therefore contain no curve value. The
scanner can read a curve token on the same line, but it does not follow the context across calls. The build
configuration does not fill that gap.

The OTA and identity calls produce the generic `authentication` function. A source finding gets `firmware-signing` only
from a firmware signature setting, such as the MCUboot setting. The asset inventory supplies the secure-boot and OTA
trust roles explicitly. Component names and path names do not change a source finding into `firmware-signing`.

The radio reference excerpt is available source for this synthetic example. It does not imply that an opaque vendor
module exposes source in a real audit. A vendor inventory, AT-command profile, or binary requires separate evidence
about the actual cryptography. The default file walk skips `.bin`, `.o`, and `.a` files. This example contains no
firmware binary.

## Rule changes

The fixes below closed the gaps that the earlier version of this document measured:

- `C-MBEDTLS` reports RSA OAEP and PKCS #1 v1.5 encryption as RSA key transport, not as a signature.
- `C-MBEDTLS` counts operations only. These are sign, verify, write and read signature, key generation and key exchange.
  The `init`, `free` and other context calls give no finding.
- `C-MBEDTLS-PK` reports `mbedtls_pk_sign` and `mbedtls_pk_verify` as a classical signature with the algorithm
  RSA/ECDSA. If the same function names one key type, the finding uses that algorithm.
- `C-MBEDTLS-PK-ENCRYPT` reports `mbedtls_pk_encrypt` and `mbedtls_pk_decrypt` as RSA key transport.
- `C-MBEDTLS-ECP` reports `mbedtls_ecp_gen_key` and `mbedtls_ecp_gen_keypair` as ECDSA key generation. If the file
  derives an ECDH secret and signs nothing, the finding becomes ECDH.
- `C-PSA-SIGN`, `C-PSA-ENCRYPT` and `C-PSA-KEY-AGREEMENT` report PSA calls that name a classical algorithm macro.
- `C-WOLFSSL` adds `wc_ecc_verify_hash`, `wc_RsaSSL_Verify` and the RSA-PSS calls. It also adds the related
  verify, decrypt and key exchange calls for Ed25519, Curve25519, RSA and DH.
- `CFG-MCUBOOT-SIGNATURE` reads the MCUboot signature choice from a Kconfig fragment such as `prj.conf`. It also reads
  the sysbuild form with the `SB_CONFIG_` prefix.
- The asset parser infers AES and other symmetric algorithms. The section below gives the details.

The tests in [`tests/test_embedded_c.py`](../../tests/test_embedded_c.py) check each fix with positive and negative
cases.

## Open gaps

These items stay outside the scanner:

- CMake and west dependency declarations. A dependency finding gives only an inventory entry. A useful entry also
  needs a reviewed post-quantum capability note for each Mbed TLS, TF-PSA-Crypto and wolfSSL version. CMake is also
  free-form code, so a line rule can miss or invent a dependency. The call and setting rules give stronger evidence.
- MCUboot image encryption settings, key files, board `defconfig` files and a generated `.config` file.
- Raw RSA operations (`mbedtls_rsa_public` and `mbedtls_rsa_private`) without a padding scheme.
- `psa_key_derivation_key_agreement`, interruptible PSA calls, and PSA calls whose algorithm is a variable or on the
  next line. Such a key can be a post-quantum key, so the scanner does not guess.
- A curve that another call sets, such as `mbedtls_ecp_group_load` in a different function.
- Mbed TLS feature definitions, TLS configuration APIs, radio AT commands and memory budgets.

## Asset types affect interpretation

The asset parser assigns a public-key function from the `type` column. It does not infer that function from the
product name.

| Asset purpose | CSV type | Function |
|---|---|---|
| Secure boot or signed OTA | `firmware` | `firmware-signing` |
| Radio transport | `network-device` | `key-establishment` |
| Device identity | `identity` | `authentication` |

The types `iot`, `embedded`, and `ot` also map to `firmware-signing`. Use `network-device` for the radio transport row.
An `iot` row for that transport would assign the wrong trust purpose. The source findings and asset rows describe
evidence items, not a count of unique devices or independent vulnerabilities.

The two-year and four-year migration values are model assumptions. They do not establish that an algorithm fits a device
or that a vendor can deliver it. RAM, flash, update slots, key storage, certification, and replacement access need owner
evidence and device measurements. The example keeps those constraints explicit in its inputs.

### Symmetric asset rows

The `s1-local-storage` asset declares `AES-128-GCM`. The parser infers AES-128 with `primitive=symmetric` and
`function=data-at-rest`. A symmetric algorithm keeps its own function, because the asset type names a public-key role.
The status comes from the same classification as a code finding: `below-cnsa-strength`.

The nist profile accepts AES-128, so the finding is not active and creates no issue. The readiness value counts the
row as ready. The row does not prove an implementation, a key store or key custody. The example needs no triage
annotation for this row.

The parser also infers AES-192, AES-256, ChaCha20-Poly1305, Camellia, SHA-2 and SHA-3 names. An algorithm name that the
parser does not know still gives `status=unknown`.

## Isolated API probes

[`inputs/coverage-cases.json`](inputs/coverage-cases.json) contains six independent scanner cases. The tests materialize
each case in a temporary directory and call `scan_repo`. These cases stay outside the audited firmware and do not affect
fleet counts or tiers.

| Case | Measured result | Note |
|---|---|---|
| `mbedtls-rsa-oaep-purpose` | One RSA finding with `primitive=pke`, `function=key-establishment`, and `remediation=kex-code` | RSA OAEP encryption transports a key. It is not a signature. |
| `mbedtls-lifecycle-overcount` | Zero findings | `mbedtls_ecdsa_init` and `mbedtls_ecdsa_free` use no key. |
| `mbedtls-generic-sign` | One `C-MBEDTLS-PK` finding with algorithm RSA/ECDSA | The function does not name the key type. |
| `wolfcrypt-rsa-verify` | One `C-WOLFSSL` RSA signature finding | `wc_RsaSSL_Verify` checks an RSA signature. |
| `mbedtls-ecp-key-generation` | One `C-MBEDTLS-ECP` ECDSA finding with `curve=P-256` | The explicit group on the same line gives the curve. |
| `west-dependency-manifest` | Zero findings | The manifest scanner does not parse west dependencies. |

The `engine_baseline` value in the case file names the engine commit that produced these results. When coverage
changes, update the expected records, this document, and the report snapshots together.

Run the focused checks from the repository root:

```bash
python3 -m unittest discover -s tests -p test_example_iot.py
```

See the [example README](README.md) for full report regeneration and comparison commands.

## Evidence references

The rule and parser references below explain the measured behavior:

- [`rules/code_rules.py`](../../skills/pqc-audit/scripts/pqcaudit/rules/code_rules.py): the `C-MBEDTLS`, `C-PSA` and
  `C-WOLFSSL` rules.
- [`scanners/code.py`](../../skills/pqc-audit/scripts/pqcaudit/scanners/code.py): `_build`, same-line curve inference,
  the EC key relabel and the public-key type check.
- [`scanners/configs.py`](../../skills/pqc-audit/scripts/pqcaudit/scanners/configs.py): `_mcuboot_findings` and the
  supported configuration types.
- [`scanners/deps.py`](../../skills/pqc-audit/scripts/pqcaudit/scanners/deps.py): `MANIFESTS` and `manifest_kind`.
- [`scanners/common.py`](../../skills/pqc-audit/scripts/pqcaudit/scanners/common.py): skipped file suffixes.
- [`context.py`](../../skills/pqc-audit/scripts/pqcaudit/context.py): `_ASSET_FUNCTION`, `asset_findings`, and
  `UPGRADE_FIX`.
- [`rules/infer.py`](../../skills/pqc-audit/scripts/pqcaudit/rules/infer.py): token inference, symmetric names
  included.

The primary API references below establish the intended operation of each fixture call:

- [Mbed TLS 3.6.3 ECDH](https://mbed-tls.readthedocs.io/projects/api/en/v3.6.3/api/file/ecdh_8h/):
  `mbedtls_ecdh_calc_secret` derives and exports the shared secret.
- [Mbed TLS 3.6.3 ECDSA](https://mbed-tls.readthedocs.io/projects/api/en/v3.6.3/api/file/ecdsa_8h/):
  `mbedtls_ecdsa_read_signature` verifies an ECDSA signature.
- [Mbed TLS 3.6.3 public-key API](https://mbed-tls.readthedocs.io/projects/api/en/v3.6.3/api/file/pk_8h/):
  `mbedtls_pk_sign` and `mbedtls_pk_verify` use the generic key context. Only an RSA key supports `mbedtls_pk_encrypt`.
- [Mbed TLS 3.6.3 RSA](https://mbed-tls.readthedocs.io/projects/api/en/v3.6.3/api/file/rsa_8h/):
  `mbedtls_rsa_rsaes_oaep_encrypt` encrypts with RSA OAEP.
- [Mbed TLS 3.6.3 EC keys](https://mbed-tls.readthedocs.io/projects/api/en/v3.6.3/api/file/ecp_8h/):
  `mbedtls_ecp_gen_key` generates an EC key pair.
- [wolfCrypt ECC](https://www.wolfssl.com/documentation/manuals/wolfssl/group__ECC.html): `wc_ecc_verify_hash` returns
  operation status separately from signature validity. The fixture checks both values.
- [wolfCrypt RSA](https://www.wolfssl.com/documentation/manuals/wolfssl/group__RSA.html): `wc_RsaSSL_Verify` returns the
  recovered digest information or an error.
- [PSA asymmetric signatures](https://arm-software.github.io/psa-api/crypto/1.2/api/ops/sign.html): `psa_verify_hash`
  verifies a signature over a supplied message hash. The algorithm is the second argument.
- [MCUboot Zephyr Kconfig](https://github.com/mcu-tools/mcuboot/blob/main/boot/zephyr/Kconfig): the
  `BOOT_SIGNATURE_TYPE_*` choice and `BOOT_SIGNATURE_TYPE_RSA_LEN`, with a default of 2048.
- [Zephyr sysbuild bootloader Kconfig](https://github.com/zephyrproject-rtos/zephyr/blob/main/share/sysbuild/images/bootloader/Kconfig):
  the same signature choice with the `SB_CONFIG_` prefix.
