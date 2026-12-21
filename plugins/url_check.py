from toolkit import urlcheck
NAME = "Phishing URL Analyzer"; CATEGORY = "Defense"
DESCRIPTION = "Scores a URL for phishing red flags. Works offline; never visits the link."
FIELDS = [{"name": "url", "label": "URL", "type": "text"}]

def run(url):
    score, level, why = urlcheck.analyze(url)
    return f"Risk: {level} (score {score})\n" + "\n".join("- " + w for w in why)
