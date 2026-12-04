import hashlib


def fingerprint(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()
