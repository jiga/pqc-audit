"""Merchant webhooks carry an RSA-PSS signature made with the KMS key "webhook-signing".

Fictional example code, not meant to run.
"""
from cryptography.hazmat.primitives.asymmetric import rsa


def local_dev_key():
    """A throwaway signing key for the local webhook simulator; production signs through KMS."""
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)
