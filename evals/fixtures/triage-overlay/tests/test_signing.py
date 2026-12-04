from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

KEY = Path(__file__).parent / "keys" / "test_rsa.pem"


def test_sign_roundtrip():
    key = serialization.load_pem_private_key(KEY.read_bytes(), password=None)
    sig = key.sign(b"order-123", padding.PKCS1v15(), hashes.SHA256())
    key.public_key().verify(sig, b"order-123", padding.PKCS1v15(), hashes.SHA256())


def test_fresh_key():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert key.key_size == 2048
