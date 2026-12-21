from toolkit import permaudit
NAME = "File Permission Auditor"; CATEGORY = "Defense"
DESCRIPTION = "Finds world-writable files in a directory (Linux/macOS)."
FIELDS = [{"name": "directory", "label": "Directory", "type": "dir"}]

def run(directory):
    r = permaudit.world_writable(directory)
    return "\n".join(r) or "No world-writable files found."
