from toolkit import portaudit
NAME = "Listening Port Auditor"; CATEGORY = "Defense"
DESCRIPTION = "Lists services listening on this computer and flags risky ones exposed to the network."
FIELDS = []

def run():
    rows = portaudit.listeners()
    if not rows:
        return "No listeners found (or permission denied; try running as administrator)."
    return "\n".join(f"{r['level']:<5} {r['addr']}:{r['port']}  {r['note']}" for r in rows)
