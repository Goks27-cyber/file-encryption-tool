import os

import pytest

from encryption import decrypt_bytes, decrypt_file, encrypt_bytes, encrypt_file, DecryptionError

PASSWORD = "correct horse battery"


def test_encrypt_text_file(tmp_path):
    src = tmp_path / "note.txt"
    src.write_text("Student Name: Rahul\nRoll Number: 101\n")
    out = tmp_path / "note.txt.enc"
    encrypt_file(str(src), str(out), PASSWORD)
    assert out.exists()
    assert b"Rahul" not in out.read_bytes()


def test_encrypt_pdf_like_binary(tmp_path):
    src = tmp_path / "doc.pdf"
    src.write_bytes(b"%PDF-1.4\n" + os.urandom(4096))
    out = tmp_path / "doc.pdf.enc"
    encrypt_file(str(src), str(out), PASSWORD)
    assert out.stat().st_size > src.stat().st_size


def test_encrypt_image_like_binary(tmp_path):
    src = tmp_path / "pic.png"
    src.write_bytes(b"\x89PNG\r\n\x1a\n" + os.urandom(2048))
    out = tmp_path / "pic.png.enc"
    dec = tmp_path / "pic_restored.png"
    encrypt_file(str(src), str(out), PASSWORD)
    decrypt_file(str(out), str(dec), PASSWORD)
    assert dec.read_bytes() == src.read_bytes()


def test_decrypt_correct_password_restores_original(tmp_path):
    original = b"top secret data"
    src = tmp_path / "a.bin"
    src.write_bytes(original)
    enc, dec = tmp_path / "a.enc", tmp_path / "a.out"
    encrypt_file(str(src), str(enc), PASSWORD)
    decrypt_file(str(enc), str(dec), PASSWORD)
    assert dec.read_bytes() == original


def test_decrypt_wrong_password_fails_and_creates_no_output(tmp_path):
    src = tmp_path / "a.bin"
    src.write_bytes(b"data")
    enc, dec = tmp_path / "a.enc", tmp_path / "a.out"
    encrypt_file(str(src), str(enc), PASSWORD)
    with pytest.raises(DecryptionError):
        decrypt_file(str(enc), str(dec), "wrong password!")
    assert not dec.exists()


def test_decrypt_modified_ciphertext_fails_authentication(tmp_path):
    src = tmp_path / "a.bin"
    src.write_bytes(b"important data" * 10)
    enc, dec = tmp_path / "a.enc", tmp_path / "a.out"
    encrypt_file(str(src), str(enc), PASSWORD)
    blob = bytearray(enc.read_bytes())
    blob[-20] ^= 0x01  # flip a bit in the ciphertext
    enc.write_bytes(bytes(blob))
    with pytest.raises(DecryptionError):
        decrypt_file(str(enc), str(dec), PASSWORD)
    assert not dec.exists()


def test_modified_header_fails_authentication():
    blob = bytearray(encrypt_bytes(b"hello", PASSWORD))
    blob[6] ^= 0x01  # salt byte
    with pytest.raises(DecryptionError):
        decrypt_bytes(bytes(blob), PASSWORD)


def test_unsupported_file_rejected():
    with pytest.raises(DecryptionError):
        decrypt_bytes(b"this is not an encrypted file at all, just text", PASSWORD)


def test_empty_file_roundtrip():
    assert decrypt_bytes(encrypt_bytes(b"", PASSWORD), PASSWORD) == b""


def test_empty_password_rejected():
    with pytest.raises(ValueError):
        encrypt_bytes(b"x", "")
    with pytest.raises(DecryptionError):
        decrypt_bytes(encrypt_bytes(b"x", PASSWORD), "")


def test_same_file_twice_gives_different_outputs():
    a = encrypt_bytes(b"same content", PASSWORD)
    b = encrypt_bytes(b"same content", PASSWORD)
    assert a != b


def test_large_file_handled(tmp_path):
    src = tmp_path / "big.bin"
    src.write_bytes(os.urandom(5 * 1024 * 1024))
    enc, dec = tmp_path / "big.enc", tmp_path / "big.out"
    encrypt_file(str(src), str(enc), PASSWORD)
    decrypt_file(str(enc), str(dec), PASSWORD)
    assert dec.read_bytes() == src.read_bytes()
