"""File Encryptor / Decryptor plugin (defense)."""
import os
import hashlib
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64

NAME = "File Encryptor/Decryptor"
CATEGORY = "Defense"
DESCRIPTION = "Password-encrypts or decrypts any file using Fernet (AES)."

FIELDS = [
    {"name": "filepath", "label": "File", "type": "file"},
    {"name": "password", "label": "Password", "type": "password"},
    {"name": "action", "label": "Action", "type": "choice", "choices": ["encrypt", "decrypt"], "default": "encrypt"},
]


def _get_fernet(password: str) -> Fernet:
    salt = hashlib.sha256(password.encode()).digest()[:16]
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200000)
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    return Fernet(key)


def run(filepath, password, action):
    if not filepath or not os.path.isfile(filepath):
        return "Error: file not found."
    if not password:
        return "Error: password required."

    try:
        fernet = _get_fernet(password)
        with open(filepath, "rb") as f:
            data = f.read()

        if action == "encrypt":
            out = filepath + ".enc"
            encrypted = fernet.encrypt(data)
            with open(out, "wb") as f:
                f.write(encrypted)
            return f"Encrypted to: {out}"
        else:
            out = filepath.replace(".enc", ".dec") if filepath.endswith(".enc") else filepath + ".dec"
            decrypted = fernet.decrypt(data)
            with open(out, "wb") as f:
                f.write(decrypted)
            return f"Decrypted to: {out}"
    except Exception as e:
        return f"Operation failed: {e}"
