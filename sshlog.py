"""sshlog - analyse SSH auth logs (auth.log / secure) for brute-force attacks."""
import argparse
import json
import re
import sys
from collections import Counter, defaultdict

FAILED = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S+) from (\S+) port")
INVALID = re.compile(r"Invalid user (\S*) from (\S+)")
ACCEPTED = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port")


def parse(lines):
    fails, users, accepted = Counter(), Counter(), []
    failed_ips = defaultdict(int)
    for line in lines:
        m = FAILED.search(line)
        if m:
            user, ip = m.groups()
            fails[ip] += 1; users[user] += 1; failed_ips[ip] += 1
            continue
        m = INVALID.search(line)
        if m:
            user, ip = m.groups()
            users[user] += 1
            continue
        m = ACCEPTED.search(line)
        if m:
            method, user, ip = m.groups()
            accepted.append({"user": user, "ip": ip, "method": method, "failures_before": failed_ips.get(ip, 0)})
    return fails, users, accepted


def analyse(lines, threshold=5):
    fails, users, accepted = parse(lines)
    attackers = [{"ip": ip, "failures": n} for ip, n in fails.most_common() if n >= threshold]
    suspicious = [a for a in accepted if a["failures_before"] >= threshold]
    return {"total_failures": sum(fails.values()), "attackers": attackers,
            "top_usernames": users.most_common(10), "accepted_logins": accepted,
            "suspicious_logins": suspicious}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sshlog", description="Analyse SSH logs for brute-force attacks.")
    ap.add_argument("logfile", nargs="?", default="/var/log/auth.log")
    ap.add_argument("--threshold", type=int, default=5, help="failures per IP to flag (default 5)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        with open(a.logfile, "r", errors="replace") as f:
            r = analyse(f, a.threshold)
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(r, indent=2))
        return 0
    print(f"Failed attempts: {r['total_failures']}")
    print(f"\nIPs with >= {a.threshold} failures:")
    for x in r["attackers"][:20]:
        print(f"  {x['ip']:<40} {x['failures']}")
    print("\nMost targeted usernames:")
    for u, n in r["top_usernames"]:
        print(f"  {u:<20} {n}")
    for s in r["suspicious_logins"]:
        print(f"\n[!] SUSPICIOUS: {s['user']} logged in from {s['ip']} ({s['method']}) after {s['failures_before']} failures")
    return 1 if r["suspicious_logins"] else 0


if __name__ == "__main__":
    sys.exit(main())
