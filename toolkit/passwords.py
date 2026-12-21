"""Features 3-5: password strength checker, secure generator, breach check (defense)."""
import hashlib
import math
import secrets
import string

COMMON = {"password", "123456", "12345678", "qwerty", "letmein", "admin", "welcome", "iloveyou", "abc123", "password1"}


def strength(pw):
    """Score 0-100 using entropy estimate plus penalties. Returns (score, label, tips)."""
    tips = []
    pool = 0
    for chars, tip in ((string.ascii_lowercase, "add lowercase"), (string.ascii_uppercase, "add uppercase"),
                       (string.digits, "add digits"), (string.punctuation, "add symbols")):
        if any(c in chars for c in pw):
            pool += len(chars)
        else:
            tips.append(tip)
    entropy = len(pw) * math.log2(pool) if pool else 0
    score = min(100, int(entropy * 100 / 80))  # ~80 bits treated as "excellent"
    if pw.lower() in COMMON:
        score, tips = min(score, 5), ["this is a commonly used password"]
    if len(pw) < 12:
        tips.append("use 12+ characters")
    label = "weak" if score < 40 else "fair" if score < 70 else "strong"
    return score, label, tips


def generate(length=16):
    """Cryptographically secure password (secrets module, not random)."""
    alphabet = string.ascii_letters + string.digits + string.punctuation
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(max(length, 8)))
        # Re-roll until every character class is present
        if all(any(c in s for c in pw) for s in (string.ascii_lowercase, string.ascii_uppercase, string.digits, string.punctuation)):
            return pw


def breach_count(pw, timeout=8):
    """Have I Been Pwned k-anonymity check: only the first 5 hash chars leave this machine."""
    import requests
    digest = hashlib.sha1(pw.encode()).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    r = requests.get(f"https://api.pwnedpasswords.com/range/{prefix}", timeout=timeout)
    r.raise_for_status()
    for line in r.text.splitlines():
        h, _, count = line.partition(":")
        if h == suffix:
            return int(count)
    return 0
