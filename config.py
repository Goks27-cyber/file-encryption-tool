import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    # Change SECRET_KEY in production (export SECRET_KEY=...)
    SECRET_KEY = os.environ.get("SECRET_KEY", os.urandom(32).hex())

    SQLALCHEMY_DATABASE_URI = "sqlite:///" + os.path.join(BASE_DIR, "instance", "database.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    ENCRYPTED_FOLDER = os.path.join(BASE_DIR, "encrypted_files")
    DECRYPTED_FOLDER = os.path.join(BASE_DIR, "decrypted_files")

    # Beginner version reads the whole file into memory, so cap the size.
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 MB

    MIN_PASSWORD_LENGTH = 8
    ENCRYPTED_EXTENSION = ".enc"
