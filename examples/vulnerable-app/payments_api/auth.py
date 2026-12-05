"""Session and API tokens."""

import os

import jwt


def issue_partner_token(user_id: str, private_key: str) -> str:
    """Partner banks verify this token with our public key."""
    # expected: py.pyjwt.asymmetric-sign
    return jwt.encode({"sub": user_id}, private_key, algorithm="RS256")


def issue_internal_token(user_id: str) -> str:
    """Short internal token signed with a shared secret."""
    secret = os.environ["INTERNAL_TOKEN_SECRET"]
    # not-a-finding
    return jwt.encode({"sub": user_id}, secret, algorithm="HS256")
