"""Encryption logic: AES-256-GCM with a PBKDF2-HMAC-SHA256 derived key.

Encrypted file layout (binary):

    MAGIC (5 bytes) | SALT (16 bytes) | NONCE (12 bytes) | CIPHERTEXT + GCM TAG

A fresh random salt and nonce are generated for EVERY encryption, so
encrypting the same file twice gives different outputs and a nonce is
never reused with the same key. The header is passed to GCM as
associated data, so tampering with it is detected too.
"""
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"FENC1"
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32  # 256-bit key
KDF_ITERATIONS = 600_000  # OWASP recommendation for PBKDF2-HMAC-SHA256
ALGORITHM_NAME = "AES-256-GCM"
HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from a password using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(data: bytes, password: str) -> bytes:
    if not password:
        raise ValueError("Password must not be empty.")
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)
    header = MAGIC + salt + nonce
    ciphertext = AESGCM(key).encrypt(nonce, data, header)
    return header + ciphertext


def encrypt_file(input_path: str, output_path: str, password: str) -> int:
    """Read input_path in binary mode, write the encrypted file to output_path.

    Returns the size in bytes of the original file.
    """
    if not password:
        raise ValueError("Password must not be empty.")
    with open(input_path, "rb") as f:
        data = f.read()
    encrypted = encrypt_bytes(data, password)
    with open(output_path, "wb") as f:
        f.write(encrypted)
    return len(data)
