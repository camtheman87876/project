# Cyber Toolkit

**Scripting for Cyber Security (CYBR3220) — Final Project**  
Author: Cameron Anderson

A Python cybersecurity toolkit with a modern dark-themed GUI. Includes both defensive tools and educational offensive tools (authorized testing only).

## Features

### Defense
- Password Strength Checker
- Secure Password Generator
- Breach Check (Have I Been Pwned)
- File Integrity Monitor
- Auth Log Analyzer
- Listening Port Auditor
- SSH Config Auditor
- File Permission Auditor
- Phishing URL Analyzer
- HTTP Header Checker
- VirusTotal Hash Lookup
- Startup Persistence Scanner
- File Encryptor/Decryptor

### Offense (authorized / educational use only)
- Port Scanner
- Hash Cracker (dictionary attack)
- Login Brute-Forcer

### Learn
- Attack & Defense Knowledge Base

## Quick Start

```bash
pip install -r requirements.txt
python gui.py
```

On Windows, use `py` instead of `python` if needed:

```powershell
py -m pip install -r requirements.txt
py gui.py
```

## Project Structure

```
├── gui.py              # Main GUI (auto-loads plugins)
├── cli.py              # Original CLI + self-test
├── requirements.txt
├── plugins/            # One file per tool
└── toolkit/            # Shared logic modules
```

## Notes

- Offensive tools are for systems you own or have written permission to test.
- VirusTotal lookup requires the `VT_API_KEY` environment variable.
- Packet sniffing features are not included in the GUI version (require admin + Npcap).

## License

Educational use — CYBR3220 Final Project.
