from toolkit import passwords
NAME = "Secure Password Generator"; CATEGORY = "Defense"
DESCRIPTION = "Generates a cryptographically secure random password."
FIELDS = [{"name": "length", "label": "Length", "type": "int", "default": 16}]

def run(length):
    return passwords.generate(int(length))
