"""Feature 9: Phishing URL Heuristic Analyzer (defense). Offline; makes no requests."""
import re
from urllib.parse import urlparse

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly"}
SUSPICIOUS_WORDS = ("login", "verify", "update", "secure", "account", "bank", "password")


def analyze(url):
    """Return (risk_score, reasons). Each heuristic adds points."""
    if "://" not in url:
        url = "http://" + url
    p = urlparse(url)
    host = (p.hostname or "").lower()
    score, why = 0, []
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        score += 3; why.append("host is a raw IP address")
    if "@" in p.netloc:
        score += 3; why.append("contains '@' (hides the real host)")
    if host.startswith("xn--") or "xn--" in host:
        score += 2; why.append("punycode domain (possible lookalike characters)")
    if host.count(".") >= 4:
        score += 2; why.append("many subdomains")
    if host in SHORTENERS:
        score += 2; why.append("URL shortener hides destination")
    if p.scheme != "https":
        score += 1; why.append("not HTTPS")
    if any(w in url.lower() for w in SUSPICIOUS_WORDS):
        score += 1; why.append("contains credential-related keywords")
    if len(url) > 100:
        score += 1; why.append("very long URL")
    level = "HIGH" if score >= 5 else "MEDIUM" if score >= 2 else "LOW"
    return score, level, why
