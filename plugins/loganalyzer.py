from toolkit import loganalyzer
NAME = "Auth Log Analyzer"; CATEGORY = "Defense"
DESCRIPTION = "Flags IPs with repeated failed SSH logins in an auth log."
FIELDS = [{"name": "path", "label": "Log file", "type": "file"},
          {"name": "threshold", "label": "Flag after N failures", "type": "int", "default": 5}]

def run(path, threshold):
    r = loganalyzer.analyze_file(path, int(threshold))
    return (f"Total failures: {r['total_failures']}\nFlagged IPs: {r['flagged_ips'] or 'none'}\n"
            f"Top usernames: {r['top_users']}")
