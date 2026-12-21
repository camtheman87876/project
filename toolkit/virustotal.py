"""Feature 10: VirusTotal Hash Lookup (defense, optional external API).

Needs a free API key in the VT_API_KEY environment variable. Only the hash is sent, never the file.
"""
import os


def parse_report(data):
    """Pure helper: summarise a VirusTotal v3 file report."""
    stats = data["data"]["attributes"]["last_analysis_stats"]
    return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0), "harmless": stats.get("harmless", 0)}


def lookup(file_hash, timeout=10):
    import requests
    key = os.environ.get("VT_API_KEY")
    if not key:
        raise RuntimeError("Set the VT_API_KEY environment variable first")
    r = requests.get(f"https://www.virustotal.com/api/v3/files/{file_hash}", headers={"x-apikey": key}, timeout=timeout)
    if r.status_code == 404:
        return {"status": "not found in VirusTotal"}
    r.raise_for_status()
    return parse_report(r.json())
