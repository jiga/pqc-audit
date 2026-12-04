"""Checkout session tokens: short-lived ES256 JWTs signed by the KMS key "session-tokens".

Fictional example code, not meant to run.
"""
import datetime

import jwt  # PyJWT

ALGORITHM = "ES256"


def issue(session_id: str, signer) -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    claims = {"sid": session_id, "iat": now, "exp": now + datetime.timedelta(minutes=15)}
    return jwt.encode(claims, signer, algorithm=ALGORITHM)


def verify(token: str, public_key) -> dict:
    return jwt.decode(token, public_key, algorithms=[ALGORITHM])
