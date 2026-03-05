"""Cryptographic operations for stegolib.

This module handles AES-256-GCM encryption, HMAC-SHA256 authentication,
PBKDF2 key derivation, and PRNG seed derivation for secure image steganography.
"""

import os
from typing import Tuple

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend


SALT_LENGTH: int = 16
KEY_LENGTH: int = 32
NONCE_LENGTH: int = 12
TAG_LENGTH: int = 16
HMAC_LENGTH: int = 32
ITERATIONS: int = 100000
PRNG_SEED_LENGTH: int = 32


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from a password using PBKDF2.

    Args:
        password: The password string to derive the key from.
        salt: A 16-byte random salt used in key derivation.

    Returns:
        A 32-byte (256-bit) derived key.

    Raises:
        ValueError: If salt is not exactly 16 bytes.
    """
    if len(salt) != SALT_LENGTH:
        raise ValueError(f"Salt must be {SALT_LENGTH} bytes, got {len(salt)}")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=ITERATIONS,
        backend=default_backend(),
    )
    return kdf.derive(password.encode())


def derive_prng_seed(password: str, context: bytes) -> bytes:
    """Derive a 32-byte seed for PRNG from password using PBKDF2.

    Uses a different context to ensure separation from encryption/HMAC keys.

    Args:
        password: The password string to derive the seed from.
        context: Context bytes for PRNG seed derivation.

    Returns:
        A 32-byte seed for PRNG.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=PRNG_SEED_LENGTH,
        salt=context,
        iterations=ITERATIONS,
        backend=default_backend(),
    )
    return kdf.derive(password.encode())


def encrypt_data(data: bytes, password: str) -> Tuple[bytes, bytes, bytes]:
    """Encrypt data using AES-256-GCM and compute HMAC-SHA256.

    Args:
        data: The plaintext bytes to encrypt.
        password: The password used to derive encryption keys.

    Returns:
        A tuple of (salt, nonce, ciphertext_with_hmac) where:
        - salt: 16-byte random salt
        - nonce: 12-byte GCM nonce
        - ciphertext_with_hmac: encrypted data + 32-byte HMAC
    """
    salt = os.urandom(SALT_LENGTH)
    key = derive_key(password, salt)
    nonce = os.urandom(NONCE_LENGTH)
    aesgcm = AESGCM(key)

    ciphertext = aesgcm.encrypt(nonce, data, None)

    hmac_key = derive_key(password, salt)
    h = hmac.HMAC(hmac_key, hashes.SHA256(), backend=default_backend())
    h.update(ciphertext)
    hmac_signature = h.finalize()

    return salt, nonce, ciphertext + hmac_signature


def decrypt_data(
    salt: bytes, nonce: bytes, ciphertext_with_hmac: bytes, password: str
) -> bytes:
    """Decrypt data after verifying HMAC-SHA256 integrity.

    Args:
        salt: The 16-byte salt used during encryption.
        nonce: The 12-byte GCM nonce used during encryption.
        ciphertext_with_hmac: The encrypted data followed by 32-byte HMAC.
        password: The password used to derive decryption keys.

    Returns:
        The decrypted plaintext bytes.

    Raises:
        ValueError: If HMAC verification fails or password is incorrect.
    """
    if len(salt) != SALT_LENGTH:
        raise ValueError(f"Salt must be {SALT_LENGTH} bytes, got {len(salt)}")

    if len(nonce) != NONCE_LENGTH:
        raise ValueError(f"Nonce must be {NONCE_LENGTH} bytes, got {len(nonce)}")

    if len(ciphertext_with_hmac) < HMAC_LENGTH:
        raise ValueError("Ciphertext too short to contain HMAC")

    ciphertext = ciphertext_with_hmac[:-HMAC_LENGTH]
    received_hmac = ciphertext_with_hmac[-HMAC_LENGTH:]

    hmac_key = derive_key(password, salt)
    h = hmac.HMAC(hmac_key, hashes.SHA256(), backend=default_backend())
    h.update(ciphertext)
    h.verify(received_hmac)

    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)
