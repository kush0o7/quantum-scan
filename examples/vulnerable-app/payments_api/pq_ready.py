"""Post-quantum key setup for the new partner channel (already migrated)."""

from cryptography.hazmat.primitives.asymmetric import mlkem


def new_channel_key():
    # not-a-finding
    return mlkem.MLKEM768PrivateKey.generate()
