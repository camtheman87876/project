"""Startup / Persistence Scanner plugin (defense)."""
import os
import platform

NAME = "Startup Persistence Scanner"
CATEGORY = "Defense"
DESCRIPTION = "Lists Windows startup programs (common malware persistence locations). Graceful on other OSes."

FIELDS = []


def run():
    system = platform.system()
    lines = [f"Detected OS: {system}\n"]

    if system != "Windows":
        lines.append("Full registry scan only available on Windows.")
        lines.append("Checking common user startup locations...")
        for d in [os.path.expanduser("~/.config/autostart"), os.path.expanduser("~/Library/LaunchAgents")]:
            if os.path.isdir(d):
                lines.append(f"\n{d}:")
                try:
                    for item in os.listdir(d)[:15]:
                        lines.append(f"  - {item}")
                except Exception:
                    lines.append("  (cannot list)")
        return "\n".join(lines)

    try:
        import winreg
    except ImportError:
        return "Error: winreg not available."

    locations = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]
    for hkey, path in locations:
        lines.append(f"\n{path}:")
        try:
            key = winreg.OpenKey(hkey, path)
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                    lines.append(f"  {name} -> {value}")
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(key)
        except FileNotFoundError:
            lines.append("  (not present)")
        except Exception as e:
            lines.append(f"  Error: {e}")

    lines.append("\nDefense: review unexpected entries, use Autoruns, disable unused startup items.")
    return "\n".join(lines)
