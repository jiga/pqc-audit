import hashlib
import ssl

from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def make_keys():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ecc = ec.generate_private_key(ec.SECP256R1())
    shared = ecc.exchange(ec.ECDH(), ecc.public_key())
    eph = X25519PrivateKey.generate()
    return priv, shared, eph


def legacy_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    return ctx


def etag(data):
    return hashlib.md5(data).hexdigest()


KEM_ALG = "kyber768"
