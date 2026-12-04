"""Settlement and chargeback files exchanged with acquiring banks.

Each file is AES-256-GCM encrypted; its key is wrapped with RSA-OAEP: to the bank's RSA-4096 key on the way out,
and to our KMS key "chargeback-files" on the way in. Card data in these files must stay confidential for
seven years. Fictional example code, not meant to run.
"""
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def seal_for_bank(bank_public_key, settlement_batch: bytes) -> bytes:
    key, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
    wrapped = bank_public_key.encrypt(key, OAEP)
    return wrapped + nonce + AESGCM(key).encrypt(nonce, settlement_batch, None)


def open_from_bank(blob: bytes, kms_unwrap) -> bytes:
    wrapped, nonce, body = blob[:512], blob[512:524], blob[524:]
    return AESGCM(kms_unwrap(wrapped)).decrypt(nonce, body, None)
