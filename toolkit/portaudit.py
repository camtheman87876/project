"""Feature 6: Local Listening-Port Auditor (defense).

Lists services listening on THIS machine and flags risky ones exposed on all interfaces.
"""
RISKY = {21: "FTP (cleartext)", 23: "Telnet (cleartext)", 445: "SMB", 3389: "RDP", 5900: "VNC", 3306: "MySQL", 6379: "Redis"}


def classify(port, addr):
    """Pure helper: decide risk level of one listener."""
    exposed = addr in ("0.0.0.0", "::", "")
    if port in RISKY and exposed:
        return "HIGH", RISKY[port] + " exposed on all interfaces"
    if exposed:
        return "INFO", "listening on all interfaces"
    return "OK", "local only"


def listeners():
    import psutil
    out = []
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return out
    for c in conns:
        if c.status == psutil.CONN_LISTEN and c.laddr:
            level, note = classify(c.laddr.port, c.laddr.ip)
            out.append({"port": c.laddr.port, "addr": c.laddr.ip, "level": level, "note": note})
    return sorted(out, key=lambda x: x["port"])
