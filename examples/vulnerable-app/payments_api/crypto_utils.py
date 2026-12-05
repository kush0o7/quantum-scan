"""Helpers for protecting card metadata at rest."""

import hashlib
import os

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def make_tenant_key():
    """Per-tenant key used by the settlement export."""
    # expected: py.cryptography.rsa-keygen
    return _rsa.generate_private_key(65537, 3072)


def encrypt_card_note(plaintext: bytes) -> tuple[bytes, bytes]:
    # not-a-finding
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    # not-a-finding
    return nonce, AESGCM(key).encrypt(nonce, plaintext, None)


def new_export_cipher() -> Fernet:
    # not-a-finding
    return Fernet(Fernet.generate_key())


def fingerprint(data: bytes) -> str:
    # not-a-finding
    return hashlib.sha256(data).hexdigest()
