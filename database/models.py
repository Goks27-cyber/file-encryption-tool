"""SQLite models. Only metadata is stored - never passwords, keys or file contents."""
from datetime import datetime

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)  # hashed login password only
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    file_operations = db.relationship("FileOperation", backref="user", lazy=True)
    settings = db.relationship("ApplicationSetting", backref="user", lazy=True)


class FileOperation(db.Model):
    __tablename__ = "file_operations"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    original_filename = db.Column(db.String(255), nullable=False)
    encrypted_filename = db.Column(db.String(255))  # generated encrypted file name
    output_filename = db.Column(db.String(255))     # stored file available for download
    operation_type = db.Column(db.String(20), nullable=False)    # Encrypt / Decrypt
    algorithm = db.Column(db.String(50), default="AES-256-GCM")
    file_size = db.Column(db.BigInteger)                         # bytes
    operation_status = db.Column(db.String(30), nullable=False)  # Success / Failed
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class ApplicationSetting(db.Model):
    __tablename__ = "application_settings"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    default_output_path = db.Column(db.Text)
    theme = db.Column(db.String(20), default="Light")  # Light or Dark
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
