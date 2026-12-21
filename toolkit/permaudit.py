"""Feature 8: File Permission Auditor (defense). Finds world-writable files (POSIX)."""
import os
import stat


def world_writable(directory, limit=200):
    found = []
    for root, _dirs, files in os.walk(directory):
        for name in files:
            p = os.path.join(root, name)
            try:
                mode = os.lstat(p).st_mode
            except OSError:
                continue
            # Skip symlinks; flag regular files anyone can write
            if stat.S_ISREG(mode) and mode & stat.S_IWOTH:
                found.append(p)
                if len(found) >= limit:
                    return found
    return found
