from toolkit import passwords
NAME = "Password Strength Checker"; CATEGORY = "Defense"
DESCRIPTION = "Scores a password and suggests improvements. Nothing is sent anywhere."
FIELDS = [{"name": "password", "label": "Password", "type": "password"}]

def run(password):
    s, label, tips = passwords.strength(password)
    return f"Score: {s}/100 ({label})\nTips: {', '.join(tips) or 'none'}"
