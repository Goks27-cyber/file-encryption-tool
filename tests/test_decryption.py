"""End-to-end tests of the Flask routes."""
import io

import pytest

from app import create_app


@pytest.fixture()
def client(tmp_path):
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///" + str(tmp_path / "test.db"),
        "UPLOAD_FOLDER": str(tmp_path / "up"),
        "ENCRYPTED_FOLDER": str(tmp_path / "enc"),
        "DECRYPTED_FOLDER": str(tmp_path / "dec"),
        "SECRET_KEY": "test",
    })
    return app.test_client()


def post_file(client, url, name, data, password, **extra):
    form = {"file": (io.BytesIO(data), name), "password": password, **extra}
    return client.post(url, data=form, content_type="multipart/form-data")


def test_pages_load(client):
    for url in ("/", "/encrypt", "/decrypt", "/history"):
        assert client.get(url).status_code == 200


def test_full_roundtrip_through_web(client):
    secret = b"Student Name: Rahul\nRoll Number: 101\n"
    r = post_file(client, "/encrypt", "student_record.txt", secret, "password123")
    assert r.status_code == 200 and b"Download" in r.data

    enc = client.get("/download/1")
    assert enc.status_code == 200
    assert secret not in enc.data

    r = post_file(client, "/decrypt", "student_record.txt.enc", enc.data, "password123")
    assert r.status_code == 200
    dec = client.get("/download/2")
    assert dec.data == secret


def test_wrong_password_logged_as_failed_and_not_downloadable(client):
    post_file(client, "/encrypt", "a.txt", b"hello", "password123")
    enc = client.get("/download/1").data
    r = post_file(client, "/decrypt", "a.txt.enc", enc, "wrongpassword", )
    assert r.status_code == 302
    assert client.get("/download/2").status_code == 404
    assert b"Failed" in client.get("/history").data


def test_empty_password_validation(client):
    r = post_file(client, "/encrypt", "a.txt", b"x", "", )
    assert r.status_code == 302


def test_short_password_rejected(client):
    r = client.post("/encrypt", data={"file": (io.BytesIO(b"x"), "a.txt"), "password": "short"},
                    content_type="multipart/form-data", follow_redirects=True)
    assert b"at least 8" in r.data


def test_no_file_selected(client):
    r = client.post("/encrypt", data={"password": "password123"}, follow_redirects=True)
    assert b"select a file" in r.data


def test_download_unknown_id_404(client):
    assert client.get("/download/999").status_code == 404


def test_filename_path_traversal_is_sanitized(client):
    r = post_file(client, "/encrypt", "../../etc/passwd", b"x", "password123")
    assert r.status_code == 200
    assert client.get("/download/1").status_code == 200
