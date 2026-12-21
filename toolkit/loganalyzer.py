"""Feature 2: Authentication Log Analyzer (defense).

Parses SSH-style auth logs and flags IPs with many failed logins (brute-force signal).
"""
import re
from collections import Counter

# Matches e.g. "Failed password for invalid user admin from 203.0.113.9 port 22 ssh2"
FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d{1,3}(?:\.\d{1,3}){3})")


def analyze(lines, threshold=5):
    """Return IPs with >= threshold failures, plus the most-targeted usernames."""
    by_ip, by_user = Counter(), Counter()
    for line in lines:
        m = FAILED.search(line)
        if m:
            by_user[m.group(1)] += 1
            by_ip[m.group(2)] += 1
    flagged = {ip: n for ip, n in by_ip.items() if n >= threshold}
    return {"flagged_ips": flagged, "top_users": by_user.most_common(5), "total_failures": sum(by_ip.values())}


def analyze_file(path, threshold=5):
    with open(path, errors="replace") as f:
        return analyze(f, threshold)
