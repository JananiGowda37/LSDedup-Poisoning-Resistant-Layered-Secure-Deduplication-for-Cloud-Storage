
"""SCFile encryption using AES-256-GCM."""

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_scfile(data):
    """
    Encrypt data using a fresh random AES-256-GCM key and nonce.

    Returns:
        key, nonce, auth_tag, ciphertext
    """
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)

    encrypted = AESGCM(key).encrypt(nonce, data, None)

    ciphertext = encrypted[:-16]
    auth_tag = encrypted[-16:]

    return key, nonce, auth_tag, ciphertext


def decrypt_scfile(key, nonce, auth_tag, ciphertext):
    """Authenticate and decrypt an SCFile."""
    if len(key) != 32:
        raise ValueError("Invalid AES-256 key length")

    if len(nonce) != 12:
        raise ValueError("Invalid AES-GCM nonce length")

    if len(auth_tag) != 16:
        raise ValueError("Invalid AES-GCM authentication tag length")

    encrypted = ciphertext + auth_tag

    return AESGCM(key).decrypt(nonce, encrypted, None)
