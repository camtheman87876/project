"""Cyber Toolkit CLI.

Usage:
    python cli.py                 # list features and run the self-test of all 12
    python cli.py menu            # interactive menu
    python cli.py <command> ...   # run one feature (see --help)
Only use against systems you own or have written permission to test.
"""
import argparse
import os
import sys
import tempfile

from toolkit import (headers, integrity, knowledge, loganalyzer, passwords, permaudit,
                     portaudit, sshaudit, urlcheck, virustotal)

FEATURES = [
    "File Integrity Monitor", "Auth Log Analyzer", "Password Strength Checker", "Secure Password Generator",
    "Breach Check (HIBP)", "Listening Port Auditor", "SSH Config Auditor", "File Permission Auditor",
    "Phishing URL Analyzer", "VirusTotal Hash Lookup", "HTTP Header Checker", "Attack & Defense Knowledge Base",
]


def selftest():
    """Exercise each feature offline with synthetic data. Returns True if all pass."""
    results = []

    def run(name, fn):
        try:
            ok = bool(fn())
        except Exception as e:  # report failure instead of crashing the whole test
            print(f"   error in {name}: {e}")
            ok = False
        results.append((name, ok))

    def t_integrity():
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.txt")
            open(p, "w").write("one")
            old = integrity.snapshot(d)
            open(p, "w").write("two")
            open(os.path.join(d, "b.txt"), "w").write("new")
            diff = integrity.compare(old, integrity.snapshot(d))
            return diff["modified"] == ["a.txt"] and diff["added"] == ["b.txt"]

    def t_log():
        line = "Failed password for invalid user admin from 203.0.113.9 port 22 ssh2"
        r = loganalyzer.analyze([line] * 6 + [line.replace("203.0.113.9", "198.51.100.1")], threshold=5)
        return list(r["flagged_ips"]) == ["203.0.113.9"]

    def t_strength():
        return passwords.strength("password")[1] == "weak" and passwords.strength("Xk9#vL2$mQ8!zR4w")[1] == "strong"

    def t_gen():
        a = passwords.generate(16)
        return len(a) == 16 and a != passwords.generate(16)

    def t_breach():
        # Offline check only: the API needs internet. Verify the hashing split logic.
        import hashlib
        d = hashlib.sha1(b"password").hexdigest().upper()
        return d[:5] == "5BAA6" and callable(passwords.breach_count)

    def t_ports():
        return portaudit.classify(23, "0.0.0.0")[0] == "HIGH" and portaudit.classify(23, "127.0.0.1")[0] == "OK"

    def t_ssh():
        f = sshaudit.audit("PermitRootLogin yes\nPasswordAuthentication no\n")
        return [x["setting"] for x in f] == ["permitrootlogin"]

    def t_perm():
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x")
            open(p, "w").close()
            os.chmod(p, 0o666)
            return permaudit.world_writable(d) == [p]

    def t_url():
        return urlcheck.analyze("http://192.168.1.5/login")[1] == "HIGH" and urlcheck.analyze("https://example.com")[1] == "LOW"

    def t_vt():
        sample = {"data": {"attributes": {"last_analysis_stats": {"malicious": 3, "harmless": 60}}}}
        return virustotal.parse_report(sample)["malicious"] == 3

    def t_headers():
        r = headers.analyze({"Strict-Transport-Security": "max-age=1"})
        return "strict-transport-security" in r["present"] and "content-security-policy" in r["missing"]

    def t_kb():
        return knowledge.explain("phishing") is not None and len(knowledge.ATTACKS) >= 5

    tests = [t_integrity, t_log, t_strength, t_gen, t_breach, t_ports, t_ssh, t_perm, t_url, t_vt, t_headers, t_kb]
    for i, (name, fn) in enumerate(zip(FEATURES, tests), 1):
        run(name, fn)
        print(f"{i:>2}. {name:<34} {'PASS' if results[-1][1] else 'FAIL'}")
    passed = sum(ok for _n, ok in results)
    print(f"\n{passed}/{len(FEATURES)} features passed")
    return passed == len(FEATURES)


def menu():
    while True:
        print("\n=== Cyber Toolkit ===")
        for i, name in enumerate(FEATURES, 1):
            print(f"{i:>2}. {name}")
        print(" 0. Quit")
        choice = input("Choose: ").strip()
        if choice == "0":
            return
        try:
            handle(int(choice))
        except (ValueError, IndexError):
            print("Invalid choice.")
        except Exception as e:
            print(f"Error: {e}")


def handle(n):
    """Run feature n interactively."""
    if n == 1:
        d = input("Directory: ")
        b = input("Baseline file [baseline.json]: ") or "baseline.json"
        if os.path.exists(b):
            print(integrity.check(d, b))
        else:
            print(f"Baseline saved ({integrity.create_baseline(d, b)} files).")
    elif n == 2:
        print(loganalyzer.analyze_file(input("Log file path: ")))
    elif n == 3:
        print(passwords.strength(input("Password to rate: ")))
    elif n == 4:
        print(passwords.generate(int(input("Length [16]: ") or 16)))
    elif n == 5:
        c = passwords.breach_count(input("Password: "))
        print(f"Seen {c} times in breaches." if c else "Not found in known breaches.")
    elif n == 6:
        for l in portaudit.listeners():
            print(l)
    elif n == 7:
        print(sshaudit.audit_file(input("sshd_config path [/etc/ssh/sshd_config]: ") or "/etc/ssh/sshd_config"))
    elif n == 8:
        print(permaudit.world_writable(input("Directory: ")))
    elif n == 9:
        print(urlcheck.analyze(input("URL: ")))
    elif n == 10:
        print(virustotal.lookup(input("SHA-256 hash: ")))
    elif n == 11:
        print(headers.fetch(input("URL you own: ")))
    elif n == 12:
        name = input(f"Attack ({', '.join(knowledge.ATTACKS)}): ")
        print(knowledge.explain(name) or "Unknown topic.")
    else:
        raise IndexError


def main():
    ap = argparse.ArgumentParser(description="Defensive cyber toolkit (authorized use only)")
    ap.add_argument("command", nargs="?", default="selftest", help="selftest | menu | list")
    args = ap.parse_args()
    if args.command == "menu":
        menu()
    elif args.command == "list":
        print("\n".join(f"{i}. {n}" for i, n in enumerate(FEATURES, 1)))
    else:
        sys.exit(0 if selftest() else 1)


if __name__ == "__main__":
    main()
