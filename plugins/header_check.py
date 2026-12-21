from toolkit import headers
NAME = "HTTP Header Checker"; CATEGORY = "Defense"
DESCRIPTION = "Reports missing security headers. Only use on sites you own or are authorized to test."
FIELDS = [{"name": "url", "label": "URL (you own)", "type": "text", "default": "https://"}]

def run(url):
    r = headers.fetch(url)
    miss = "\n".join(f"- {h}: {why}" for h, why in r["missing"].items()) or "none"
    return f"Present: {', '.join(r['present']) or 'none'}\nMissing:\n{miss}"
