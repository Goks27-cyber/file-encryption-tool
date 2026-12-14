import os
import uuid

from flask import Flask, abort, flash, redirect, render_template, request, send_file, url_for
from werkzeug.utils import secure_filename

from config import BASE_DIR, Config
from database import FileOperation, db
from encryption import DecryptionError, decrypt_file, encrypt_file
from encryption.encrypt import ALGORITHM_NAME


def create_app(config_overrides=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if config_overrides:
        app.config.update(config_overrides)

    for key in ("UPLOAD_FOLDER", "ENCRYPTED_FOLDER", "DECRYPTED_FOLDER"):
        os.makedirs(app.config[key], exist_ok=True)
    os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)

    db.init_app(app)
    with app.app_context():
        db.create_all()

    # ------------------------------------------------------------ helpers
    def validate_request(password_field="password", need_confirm=False):
        """Return (uploaded_file, password, error_message)."""
        file = request.files.get("file")
        password = request.form.get(password_field, "")

        if file is None or file.filename == "":
            return None, None, "Please select a file."
        if not password:
            return None, None, "Password cannot be empty."
        if len(password) < app.config["MIN_PASSWORD_LENGTH"]:
            return None, None, f"Password must be at least {app.config['MIN_PASSWORD_LENGTH']} characters."
        if need_confirm:
            confirm = request.form.get("confirm_password", "")
            if confirm and confirm != password:
                return None, None, "Passwords do not match."
        if not secure_filename(file.filename):
            return None, None, "Invalid file name."
        return file, password, None

    def log_operation(original, output, op_type, size, status):
        record = FileOperation(
            original_filename=original,
            encrypted_filename=output if op_type == "Encrypt" else original,
            output_filename=output if status == "Success" else None,
            operation_type=op_type,
            algorithm=ALGORITHM_NAME,
            file_size=size,
            operation_status=status,
        )
        db.session.add(record)
        db.session.commit()
        return record

    def save_upload(file):
        """Save upload under a random name so user-supplied names never touch paths."""
        path = os.path.join(app.config["UPLOAD_FOLDER"], uuid.uuid4().hex)
        file.save(path)
        return path

    # ------------------------------------------------------------- routes
    @app.route("/")
    def index():
        ok = FileOperation.operation_status == "Success"
        stats = {
            "encrypted": FileOperation.query.filter(ok, FileOperation.operation_type == "Encrypt").count(),
            "decrypted": FileOperation.query.filter(ok, FileOperation.operation_type == "Decrypt").count(),
        }
        recent = FileOperation.query.order_by(FileOperation.created_at.desc()).limit(5).all()
        return render_template("index.html", stats=stats, recent=recent)

    @app.route("/encrypt", methods=["GET", "POST"])
    def encrypt():
        if request.method == "GET":
            return render_template("encrypt.html")

        file, password, error = validate_request(need_confirm=True)
        if error:
            flash(error, "danger")
            return redirect(url_for("encrypt"))

        original = secure_filename(file.filename)
        out_name = f"{uuid.uuid4().hex}_{original}{app.config['ENCRYPTED_EXTENSION']}"
        out_path = os.path.join(app.config["ENCRYPTED_FOLDER"], out_name)
        upload_path = save_upload(file)
        try:
            size = encrypt_file(upload_path, out_path, password)
        except Exception:
            log_operation(original, None, "Encrypt", None, "Failed")
            flash("Encryption failed.", "danger")
            return redirect(url_for("encrypt"))
        finally:
            if os.path.exists(upload_path):
                os.remove(upload_path)

        record = log_operation(original, out_name, "Encrypt", size, "Success")
        flash("File encrypted successfully.", "success")
        return render_template("encrypt.html", download_id=record.id,
                               download_name=original + app.config["ENCRYPTED_EXTENSION"])

    @app.route("/decrypt", methods=["GET", "POST"])
    def decrypt():
        if request.method == "GET":
            return render_template("decrypt.html")

        file, password, error = validate_request()
        if error:
            flash(error, "danger")
            return redirect(url_for("decrypt"))

        original = secure_filename(file.filename)
        base = original[:-len(app.config["ENCRYPTED_EXTENSION"])] \
            if original.endswith(app.config["ENCRYPTED_EXTENSION"]) else original + ".decrypted"
        out_name = f"{uuid.uuid4().hex}_{base}"
        out_path = os.path.join(app.config["DECRYPTED_FOLDER"], out_name)
        upload_path = save_upload(file)
        try:
            size = decrypt_file(upload_path, out_path, password)
        except DecryptionError as exc:
            log_operation(original, None, "Decrypt", None, "Failed")
            flash(str(exc), "danger")
            return redirect(url_for("decrypt"))
        except Exception:
            log_operation(original, None, "Decrypt", None, "Failed")
            flash("Decryption failed.", "danger")
            return redirect(url_for("decrypt"))
        finally:
            if os.path.exists(upload_path):
                os.remove(upload_path)

        record = log_operation(original, out_name, "Decrypt", size, "Success")
        flash("File decrypted successfully.", "success")
        return render_template("decrypt.html", download_id=record.id, download_name=base)

    @app.route("/history")
    def history():
        records = FileOperation.query.order_by(FileOperation.created_at.desc()).all()
        return render_template("history.html", records=records)

    @app.route("/download/<int:op_id>")
    def download(op_id):
        record = db.session.get(FileOperation, op_id)
        if record is None or not record.output_filename or record.operation_status != "Success":
            abort(404)
        folder = app.config["ENCRYPTED_FOLDER"] if record.operation_type == "Encrypt" \
            else app.config["DECRYPTED_FOLDER"]
        # output_filename comes from our own DB (uuid-prefixed); still resolve and
        # confirm it stays inside the expected folder.
        path = os.path.realpath(os.path.join(folder, record.output_filename))
        if not path.startswith(os.path.realpath(folder) + os.sep) or not os.path.isfile(path):
            abort(404)
        # strip the uuid prefix for the user-facing download name
        pretty = record.output_filename.split("_", 1)[-1]
        return send_file(path, as_attachment=True, download_name=pretty)

    @app.errorhandler(413)
    def too_large(_):
        flash("File is too large.", "danger")
        return redirect(url_for("index"))

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=False)
