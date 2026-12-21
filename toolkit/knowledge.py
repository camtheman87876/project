"""Feature 12: Attack & Defense Knowledge Base (educational).

Explains common attacks (what / how / how this toolkit relates / how to defend).
Explanations only: this module contains no attack code.
"""

ATTACKS = {
    "brute-force": {
        "what": "Repeatedly guessing credentials until one works.",
        "how": "Automated login attempts using password lists against SSH, RDP, web logins.",
        "toolkit": "Log Analyzer shows what it looks like from the defender side: many failures from one IP.",
        "defense": "Account lockout, rate limiting, MFA, key-based SSH, fail2ban, strong passwords.",
    },
    "phishing": {
        "what": "Tricking a user into giving up credentials or running malware via fake messages or sites.",
        "how": "Lookalike domains, urgent wording, shortened links, fake login pages.",
        "toolkit": "URL Analyzer scores the same red flags attackers rely on.",
        "defense": "User training, MFA, email filtering, checking domains, password managers (they will not autofill on fake domains).",
    },
    "weak-credentials": {
        "what": "Compromise through easy or reused passwords.",
        "how": "Attackers try common passwords and leaked credential lists first.",
        "toolkit": "Password Checker and Breach Check measure how exposed a password is.",
        "defense": "Long unique passwords, password manager, MFA, breach monitoring.",
    },
    "file-tampering": {
        "what": "Modifying system or application files to hide malware or persist.",
        "how": "Replacing binaries or configs after gaining access.",
        "toolkit": "Integrity Monitor detects changed, added, or removed files via hashes.",
        "defense": "Baselines, read-only mounts, least privilege, tripwire-style monitoring.",
    },
    "exposed-services": {
        "what": "Attackers target network services that should not be reachable.",
        "how": "Scanning for open ports, then exploiting weak or outdated services.",
        "toolkit": "Port Auditor lists what YOUR machine exposes so you can close it.",
        "defense": "Firewall rules, disable unused services, bind to localhost, patch.",
    },
    "misconfiguration": {
        "what": "Insecure settings that give attackers an easy way in.",
        "how": "Root login over SSH, password auth, world-writable files, missing HTTP headers.",
        "toolkit": "SSH Auditor, Permission Auditor, and Header Checker find these.",
        "defense": "Hardening baselines (CIS), regular audits, least privilege.",
    },
    "malware": {
        "what": "Malicious software delivered through downloads or attachments.",
        "how": "Trojanized files that look legitimate.",
        "toolkit": "VirusTotal Lookup checks a file hash against many antivirus engines.",
        "defense": "Endpoint protection, hash checks, application allowlisting, patching.",
    },
}


def explain(name):
    return ATTACKS.get(name.lower())
