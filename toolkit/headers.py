"""Feature 11: HTTP Security Header Checker (defense). Audit sites YOU own or are authorized to test."""

EXPECTED = {
    "strict-transport-security": "Forces HTTPS (HSTS)",
    "content-security-policy": "Mitigates XSS and injection",
    "x-frame-options": "Mitigates clickjacking",
    "x-content-type-options": "Stops MIME sniffing",
    "referrer-policy": "Limits referrer leakage",
}


def analyze(headers):
    """Pure helper: which expected headers are present/missing."""
    lower = {k.lower() for k in headers}
    return {"present": sorted(h for h in EXPECTED if h in lower), "missing": {h: why for h, why in EXPECTED.items() if h not in lower}}


def fetch(url, timeout=8):
    import requests
    r = requests.get(url, timeout=timeout)
    return analyze(r.headers)
