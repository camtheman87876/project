"""Port Scanner plugin (offense — authorized testing only)."""
import socket

NAME = "Port Scanner"
CATEGORY = "Offense"
DESCRIPTION = "Scans a host for common open ports and labels the service. Only use on systems you own or are authorized to test."

FIELDS = [
    {"name": "host", "label": "Target host/IP", "type": "text", "default": "127.0.0.1"},
]

COMMON = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}


def run(host):
    if not host.strip():
        return "Error: host required."
    lines = [f"Scanning {host} for common ports...\n"]
    open_count = 0
    for port, service in COMMON.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.8)
            if sock.connect_ex((host, port)) == 0:
                lines.append(f"OPEN  {port:5}  {service}")
                open_count += 1
            sock.close()
        except Exception:
            pass
    lines.append(f"\n{open_count} open port(s) found.")
    lines.append("Defense: close unused ports, use a firewall, monitor with IDS.")
    return "\n".join(lines)
