"""Decryption logic. Verifies the GCM authentication tag automatically.

The output file is only created AFTER successful authentication, so a
wrong password or a modified file never leaves a partial output behind.
"""
from cryptography.exceptions import InvalidTag

from .encrypt import HEADER_SIZE, MAGIC, NONCE_SIZE, SALT_SIZE, derive_key
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class DecryptionError(Exception):
    """Raised for wrong password, tampered data, or an invalid file."""


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    if not password:
        raise DecryptionError("Password must not be empty.")
    # header + at least the 16-byte GCM tag
    if len(blob) < HEADER_SIZE + 16 or not blob.startswith(MAGIC):
        raise DecryptionError("Not a valid encrypted file.")

    salt = blob[len(MAGIC): len(MAGIC) + SALT_SIZE]
    nonce = blob[len(MAGIC) + SALT_SIZE: HEADER_SIZE]
    header = blob[:HEADER_SIZE]
    ciphertext = blob[HEADER_SIZE:]

    key = derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag:
        raise DecryptionError("Incorrect password or the file has been modified.")


def decrypt_file(input_path: str, output_path: str, password: str) -> int:
    """Decrypt input_path into output_path. Returns decrypted size in bytes."""
    with open(input_path, "rb") as f:
        blob = f.read()
    plaintext = decrypt_bytes(blob, password)  # raises before anything is written
    with open(output_path, "wb") as f:
        f.write(plaintext)
    return len(plaintext)
