"""Terminal attestation: each payment terminal signs its boot report with an ECDSA P-256 device key whose
certificate chains to the Terminal Root CA (ACM Private CA).

Fictional example code, not meant to run.
"""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def verify_report(device_public_key, report: bytes, signature: bytes) -> None:
    device_public_key.verify(signature, report, ec.ECDSA(hashes.SHA256()))
