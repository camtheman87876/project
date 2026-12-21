"""Feature 7: SSH Configuration Auditor (defense)."""

# setting -> (insecure value, advice)
RULES = {
    "permitrootlogin": ("yes", "Set PermitRootLogin no"),
    "passwordauthentication": ("yes", "Prefer key-based auth: PasswordAuthentication no"),
    "permitemptypasswords": ("yes", "Set PermitEmptyPasswords no"),
    "x11forwarding": ("yes", "Disable X11Forwarding unless needed"),
    "protocol": ("1", "Use SSH protocol 2 only"),
}


def audit(text):
    """Parse sshd_config text, return list of findings. Missing settings are not flagged."""
    findings = []
    seen = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        parts = line.split(None, 1)
        if len(parts) == 2:
            seen[parts[0].lower()] = parts[1].strip().lower()
    for key, (bad, advice) in RULES.items():
        if seen.get(key) == bad:
            findings.append({"setting": key, "value": bad, "advice": advice})
    return findings


def audit_file(path="/etc/ssh/sshd_config"):
    with open(path, errors="replace") as f:
        return audit(f.read())
