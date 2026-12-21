"""Feature 1: File Integrity Monitor (defense).

Detects tampering by comparing SHA-256 hashes against a saved baseline.
"""
import hashlib
import json
import os


def sha256_file(path, chunk=65536):
    """Hash a file in chunks so large files do not fill memory."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def snapshot(directory):
    """Return {relative_path: sha256} for every readable file under directory."""
    result = {}
    for root, _dirs, files in os.walk(directory):
        for name in files:
            full = os.path.join(root, name)
            try:
                result[os.path.relpath(full, directory)] = sha256_file(full)
            except OSError:
                continue  # unreadable file: skip rather than crash
    return result


def create_baseline(directory, baseline_path):
    data = snapshot(directory)
    with open(baseline_path, "w") as f:
        json.dump(data, f, indent=2)
    return len(data)


def compare(old, new):
    """Pure comparison of two snapshots. Returns added / removed / modified lists."""
    return {
        "added": sorted(set(new) - set(old)),
        "removed": sorted(set(old) - set(new)),
        "modified": sorted(p for p in old if p in new and old[p] != new[p]),
    }


def check(directory, baseline_path):
    with open(baseline_path) as f:
        old = json.load(f)
    return compare(old, snapshot(directory))
