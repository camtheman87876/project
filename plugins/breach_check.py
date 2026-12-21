from toolkit import passwords
NAME = "Breach Check (HIBP)"; CATEGORY = "Defense"
DESCRIPTION = "Checks if a password appears in known breaches. Only a 5-character hash prefix is sent."
FIELDS = [{"name": "password", "label": "Password", "type": "password"}]

def run(password):
    c = passwords.breach_count(password)
    return f"Seen {c:,} times in breaches. Do not use it." if c else "Not found in known breaches."
