from toolkit import integrity
NAME = "File Integrity Monitor"; CATEGORY = "Defense"
DESCRIPTION = "First run saves a baseline of file hashes; later runs report added, removed, or modified files."
FIELDS = [{"name": "directory", "label": "Directory", "type": "dir"},
          {"name": "baseline", "label": "Baseline file", "type": "text", "default": "baseline.json"}]

def run(directory, baseline):
    import os
    if os.path.exists(baseline):
        r = integrity.check(directory, baseline)
        return "\n".join(f"{k}: {v}" for k, v in r.items())
    return f"Baseline saved with {integrity.create_baseline(directory, baseline)} files."
