"""Webhook signing keys for merchants."""

from cryptography.hazmat.primitives.asymmetric import rsa


def new_webhook_signing_key():
    """Create the key pair we use to sign webhook calls to merchants."""
    # expected: py.cryptography.rsa-keygen
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
