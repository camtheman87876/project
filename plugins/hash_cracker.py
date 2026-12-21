"""Hash Cracker plugin (offense — dictionary attack, educational)."""
import hashlib
import os

NAME = "Hash Cracker"
CATEGORY = "Offense"
DESCRIPTION = "Dictionary attack against a password hash (MD5/SHA1/SHA256). Educational / authorized use only."

FIELDS = [
    {"name": "target_hash", "label": "Target hash", "type": "text"},
    {"name": "algo", "label": "Algorithm", "type": "choice", "choices": ["md5", "sha1", "sha256"], "default": "md5"},
    {"name": "wordlist", "label": "Wordlist file (optional)", "type": "file"},
]


def run(target_hash, algo, wordlist):
    target_hash = target_hash.strip().lower()
    if not target_hash:
        return "Error: hash required."

    if wordlist and os.path.isfile(wordlist):
        try:
            with open(wordlist, "r", errors="ignore") as f:
                words = [ln.strip() for ln in f if ln.strip()]
        except Exception as e:
            return f"Error reading wordlist: {e}"
    else:
        words = ["password", "123456", "admin", "letmein", "welcome", "monkey", "dragon", "qwerty", "password123", "secret"]

    hash_func = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256}.get(algo)
    if not hash_func:
        return "Unsupported algorithm."

    for word in words:
        if hash_func(word.encode()).hexdigest() == target_hash:
            return f"Password found: {word}\n\nDefense: use strong unique passwords + salted slow hashes (bcrypt/argon2) + MFA."

    return f"Not found in {len(words)} words.\n\nDefense: strong unique passwords + salted slow hashes + MFA."
