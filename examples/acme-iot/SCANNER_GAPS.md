# Embedded scanner coverage

This example tests the scanner from commit `23e9dc997da19bfa1e86fdd9626fcb318713e96b`, which includes the migration changes from PR #2.
The fleet uses synthetic source, declared assets, and explicit deployment assumptions.
The scanner does not inspect a deployed device.
The source scan reads 16 files and returns five findings with no errors.
The five findings comprise three ECDH calls and two ECDSA calls.
The optional CMake target needs a compatible local SDK.
The audit checks do not compile the SDK or execute device cryptography.

## Source evidence and declared assets

The files below are relative to [`inputs/repo`](inputs/repo/).
`C-MBEDTLS` identifies selected mbed TLS API calls.
`ASSET-CRYPTO` identifies rows from [`inputs/assets.csv`](inputs/assets.csv).
An asset row records a supplied fact, not a source discovery.

| Input | Current result | Limit |
|---|---|---|
| `firmware/telemetry/key_exchange.c` | `C-MBEDTLS`, ECDH, `key-establishment` | The source shows a classical key exchange operation. It does not prove an active TLS configuration. |
| `firmware/legacy/key_exchange.c` | `C-MBEDTLS`, ECDH, `key-establishment` | The hardware replacement requirement comes from context. The scanner cannot derive it from the call. |
| `modules/radio/reference_key_exchange.c` | `C-MBEDTLS`, ECDH, `key-establishment` | This synthetic source excerpt supplies visibility into the fictional module. A module binary alone does not supply that visibility. |
| `firmware/ota/verify_update.c` | `C-MBEDTLS`, ECDSA, `authentication`, `sig-code` | The scanner identifies the primitive. It does not infer the firmware trust role. |
| `firmware/identity/sign_challenge.c` | `C-MBEDTLS`, ECDSA, `authentication`, `sig-code` | The scanner does not prove key custody, device enrollment, or certificate rotation. |
| `firmware/boot/verify_image.c` | No finding for `mbedtls_pk_verify` | The generic public-key API hides the primitive from the current rule. The boot asset supplies the missing inventory entry. |
| `firmware/boot/mcuboot.conf` | No finding from the RSA boot configuration | The configuration scanner does not parse MCUboot signature choices or key references. |
| `firmware/identity/psa_verify.c` | No finding for `psa_verify_hash` | The scanner does not recognize this PSA API or its ECDSA algorithm macro. |
| `firmware/ota/wolfcrypt_verify.c` | No finding for `wc_ecc_verify_hash` | The wolfCrypt rule omits this signature verification API. |
| `firmware/config/mbedtls_config.h` | No finding from the mbed TLS feature definitions | A build feature definition does not become a protocol or capability finding. |
| `firmware/config/tls_profile.c` | No finding from the mbed TLS TLS configuration APIs | Cipher suites, protocol limits, and group choices require manual review. |
| `CMakeLists.txt` | No dependency finding for mbed TLS | The manifest scanner does not parse CMake dependencies. |
| `modules/radio/host_commands.c` | No finding from the module AT commands | The fictional command interface does not expose the implementation, negotiated parameters, or vendor roadmap. |
| `boards/legacy_l0.ld` | No finding from RAM or flash limits | The scanner does not estimate post-quantum memory, image size, latency, or energy needs. |

The ECDH call sites do not name a curve on the matched line.
Their findings therefore contain no curve value.
The scanner can read a curve token on the same line, but it does not follow the context across calls.
The build configuration does not fill that gap.

The OTA verification call produces the same generic authentication function as the device identity signature call.
The asset inventory supplies the secure-boot and OTA trust roles explicitly.
Component names and path names do not change a source finding into `firmware-signing`.

The radio reference excerpt is available source for this synthetic example.
It does not imply that an opaque vendor module exposes source in a real audit.
A vendor inventory, AT-command profile, or binary requires separate evidence about the actual cryptography.
The default file walk skips `.bin`, `.o`, and `.a` files.
This example contains no firmware binary.

## Asset types affect interpretation

The asset parser assigns a function from the `type` column.
It does not infer that function from the product name.

| Asset purpose | CSV type | Function |
|---|---|---|
| Secure boot or signed OTA | `firmware` | `firmware-signing` |
| Radio transport | `network-device` | `key-establishment` |
| Device identity | `identity` | `authentication` |

The types `iot`, `embedded`, and `ot` also map to `firmware-signing`.
Use `network-device` for the radio transport row.
An `iot` row for that transport would assign the wrong trust purpose.
The source findings and asset rows describe evidence items, not a count of unique devices or independent vulnerabilities.

The two-year and four-year migration values are model assumptions.
They do not establish that an algorithm fits a device or that a vendor can deliver it.
RAM, flash, update slots, key storage, certification, and replacement access need owner evidence and device measurements.
The example keeps those constraints explicit in its inputs.

### Symmetric asset parser gap

The `s1-local-storage` asset declares `AES-128-GCM`.
The algorithm inference helper does not recognize AES in an asset row.
The asset parser therefore reports `status=unknown`, `primitive=signature`, and `function=authentication`.
That result is a parser limitation, not evidence of an unknown algorithm or a quantum break of AES.

The example marks finding `F-bd24e2d545` as `false_positive` with an explanation in the annotations.
The scored output preserves the original evidence and its triage state.
The example does not insert a synthetic post-quantum-safe finding to replace it.
The readiness percentage does not measure the safety of this excluded symmetric control.

## Isolated API probes

[`inputs/coverage-cases.json`](inputs/coverage-cases.json) contains six independent scanner cases.
The tests materialize each case in a temporary directory and call `scan_repo`.
These cases stay outside the audited firmware and do not affect fleet counts or tiers.

| Case | Measured result | Gap |
|---|---|---|
| `mbedtls-rsa-oaep-purpose` | One RSA finding with `primitive=signature`, `function=authentication`, and `remediation=sig-code` | The call encrypts with RSA OAEP. The scanner assigns the wrong purpose. |
| `mbedtls-lifecycle-overcount` | Two ECDSA findings | `mbedtls_ecdsa_init` and `mbedtls_ecdsa_free` each count, although the case performs no signature operation. |
| `mbedtls-generic-sign` | Zero findings | `mbedtls_pk_sign` is absent from the current rule. |
| `wolfcrypt-rsa-verify` | Zero findings | `wc_RsaSSL_Verify` is absent from the current rule. |
| `mbedtls-ecp-key-generation` | Zero findings | `mbedtls_ecp_gen_key` is absent even with an explicit P-256 group. |
| `west-dependency-manifest` | Zero findings | The manifest scanner does not parse west dependencies. |

The RSA purpose error follows from the `C-MBEDTLS` capture group.
That group captures `rsa`, and the inference helper selects the signature purpose before it examines the full API name.
The lifecycle overcount follows from the same broad rule, which accepts any suffix after `mbedtls_ecdsa_`.

The tests assert current observations, including the known misses.
When coverage improves, update the expected records, this document, and the report snapshots together.
No scanner rule changes form part of this example.

Run the focused checks from the repository root:

```bash
python3 -m unittest discover -s tests -p test_example_iot.py
```

See the [example README](README.md) for full report regeneration and comparison commands.

## Evidence references

The rule and parser references below explain the measured behavior:

- [`rules/code_rules.py`](../../skills/pqc-audit/scripts/pqcaudit/rules/code_rules.py): `C-MBEDTLS` and `C-WOLFSSL`.
- [`scanners/code.py`](../../skills/pqc-audit/scripts/pqcaudit/scanners/code.py): `_build` and same-line curve inference.
- [`scanners/deps.py`](../../skills/pqc-audit/scripts/pqcaudit/scanners/deps.py): `MANIFESTS` and `manifest_kind`.
- [`scanners/configs.py`](../../skills/pqc-audit/scripts/pqcaudit/scanners/configs.py): supported configuration types.
- [`scanners/common.py`](../../skills/pqc-audit/scripts/pqcaudit/scanners/common.py): skipped file suffixes.
- [`context.py`](../../skills/pqc-audit/scripts/pqcaudit/context.py): `_ASSET_FUNCTION`, `asset_findings`, and `UPGRADE_FIX`.
- [`rules/infer.py`](../../skills/pqc-audit/scripts/pqcaudit/rules/infer.py): asset token inference without an AES entry.

The primary API references below establish the intended operation of each fixture call:

- [Mbed TLS 3.6.3 ECDH](https://mbed-tls.readthedocs.io/projects/api/en/v3.6.3/api/file/ecdh_8h/): `mbedtls_ecdh_calc_secret` derives and exports the shared secret.
- [Mbed TLS 3.6.3 ECDSA](https://mbed-tls.readthedocs.io/projects/api/en/v3.6.3/api/file/ecdsa_8h/): `mbedtls_ecdsa_read_signature` verifies an ECDSA signature.
- [Mbed TLS 3.6.3 public-key API](https://mbed-tls.readthedocs.io/projects/api/en/v3.6.3/api/file/pk_8h/): `mbedtls_pk_sign` and `mbedtls_pk_verify` use the generic key context.
- [Mbed TLS 3.6.3 RSA](https://mbed-tls.readthedocs.io/projects/api/en/v3.6.3/api/file/rsa_8h/): `mbedtls_rsa_rsaes_oaep_encrypt` encrypts with RSA OAEP.
- [Mbed TLS 3.6.3 EC keys](https://mbed-tls.readthedocs.io/projects/api/en/v3.6.3/api/file/ecp_8h/): `mbedtls_ecp_gen_key` generates an EC key pair.
- [wolfCrypt ECC](https://www.wolfssl.com/documentation/manuals/wolfssl/group__ECC.html): `wc_ecc_verify_hash` returns operation status separately from signature validity. The fixture checks both values.
- [wolfCrypt RSA](https://www.wolfssl.com/documentation/manuals/wolfssl/group__RSA.html): `wc_RsaSSL_Verify` returns the recovered digest information or an error.
- [PSA asymmetric signatures](https://arm-software.github.io/psa-api/crypto/1.2/api/ops/sign.html): `psa_verify_hash` verifies a signature over a supplied message hash.
