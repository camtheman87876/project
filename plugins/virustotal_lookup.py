from toolkit import virustotal
NAME = "VirusTotal Hash Lookup"; CATEGORY = "Defense"
DESCRIPTION = "Looks up a file hash on VirusTotal. Needs the VT_API_KEY environment variable."
FIELDS = [{"name": "file_hash", "label": "SHA-256 hash", "type": "text"}]

def run(file_hash):
    return str(virustotal.lookup(file_hash.strip()))
