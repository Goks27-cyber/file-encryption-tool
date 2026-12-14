# File Encryption and Decryption Tool

Beginner-friendly cybersecurity project (Python + Flask). Encrypts and decrypts files with **AES-256-GCM**, using a key derived from the user's password with **PBKDF2-HMAC-SHA256**. Operation history is stored in **SQLite**.

## Problem statement
Confidential files stored or shared without encryption can be read by anyone who gets access to the device or channel. This tool lets users encrypt files with a password and restore them only with the correct password.

## Features
- Select a file, enter a password, encrypt, download the `.enc` file
- Decrypt with the correct password and restore the original file
- Authentication tag check: wrong password or a modified file is rejected, and no partial output is written
- Fresh random salt and nonce for every encryption (same file twice gives different output)
- Dashboard with totals and recent activity, plus a full history page
- Input validation, sanitized file names, 50 MB size limit

## Technology stack
| Component | Technology |
|---|---|
| Language | Python 3 |
| Frontend | HTML, CSS, Bootstrap |
| Backend | Flask |
| Encryption | AES-256-GCM |
| Key derivation | PBKDF2-HMAC-SHA256 (600,000 iterations) |
| Library | Python `cryptography` |
| Database | SQLite via Flask-SQLAlchemy |

## Installation
```bash
cd file-encryption-tool
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Linux / macOS
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

## Run the tests
```bash
python -m pytest tests -v
```

## Project structure
```
file-encryption-tool/
├── app.py                 Main Flask application
├── config.py              Settings
├── requirements.txt
├── encryption/
│   ├── encrypt.py         Encryption logic
│   └── decrypt.py         Decryption logic
├── database/
│   └── models.py          users, file_operations, application_settings
├── templates/             index, encrypt, decrypt, history
├── static/css, static/js
├── uploads/ encrypted_files/ decrypted_files/
├── tests/                 test_encryption.py, test_decryption.py
├── instance/database.db   created on first run
└── README.md
```

## Routes
| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Dashboard |
| GET | `/encrypt` | Encryption page |
| POST | `/encrypt` | Encrypt selected file |
| GET | `/decrypt` | Decryption page |
| POST | `/decrypt` | Decrypt selected file |
| GET | `/history` | Activity history |
| GET | `/download/<id>` | Download output file |

## Encrypted file format
`MAGIC "FENC1" (5) | salt (16) | nonce (12) | ciphertext + GCM tag`. The header is authenticated as associated data.

## Security considerations
- Never stores passwords, keys or file contents in the database - only metadata
- A new salt and nonce for every operation; a nonce is never reused with a key
- Decryption writes output only after the authentication tag verifies
- Uploads are saved under random names and deleted right after processing
- Downloads are resolved by database id and confined to the output folders
- Set `SECRET_KEY` as an environment variable for any real deployment
- This is a local learning app: there is no login, so run it only on your own machine. Add authentication (the `users` table is ready) before exposing it to others

## Known limitations / future enhancements
Files are read fully into memory (the beginner approach). Planned: chunked authenticated encryption for large files, RSA key exchange, multi-user login, file integrity verification, password generator, cloud storage.
