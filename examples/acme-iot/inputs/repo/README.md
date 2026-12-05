# Acme IoT fixture repository

Acme IoT does not exist. Every device, vendor, host and resource budget is synthetic.
The example is not affiliated with Mbed TLS, Arm, wolfSSL or MCUboot.

This repository contains audit source fixtures. It is not a complete firmware product.
Each wrapper accepts initialized library contexts from its caller. Each wrapper propagates the library result.
The caller owns peer validation, complete-message hashes, key custody, replay protection and rollback counters.

The primary fixtures use the Mbed TLS 3.6 API shape. The alternative files show wolfCrypt and PSA verification gaps.
`CMakeLists.txt` describes a static archive for the primary wrappers when a compatible SDK exists locally.
The audit needs no SDK, C compiler, board, network access or package download.
The reproduction checks validate the Python audit pipeline. They do not execute these cryptographic operations.

## Scope

| Path | Purpose |
|---|---|
| `firmware/boot` | An RSA secure-boot check through the public-key abstraction API |
| `firmware/ota` | An ECDSA OTA check and an alternative wolfCrypt port |
| `firmware/identity` | An ECDSA device challenge and an alternative PSA port |
| `firmware/telemetry` | ECDH in firmware with a two-year fleet rollout |
| `firmware/legacy` | ECDH in ROM with a four-year replacement plan |
| `modules/radio` | A fictional vendor source excerpt and host AT commands |
| `firmware/config`, `boards` | TLS settings and a constrained memory map |
| `fleet.json` | Three synthetic cohorts with 10,000 devices in total |

The radio source excerpt is available for this example. The host commands do not reveal all module internals.
The declared asset inventory separately records module firmware trust as unknown.
The boot wrapper receives a provisioned public-key context. The fixture needs no key bytes to demonstrate the gap.
