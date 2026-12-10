"""weblog - detect attack patterns in Nginx/Apache access logs (combined format)."""
import argparse
import json
import re
import sys
import urllib.parse
from collections import Counter, defaultdict

LINE = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(\S+) (\S+)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?')
RULES = [
    ("sql-injection", r"(union(\s|\+|/\*.*?\*/)+select|information_schema|'\s*or\s*'?1'?\s*=\s*'?1|sleep\s*\(\d|benchmark\s*\(|;\s*drop\s+table|\bselect\b.+\bfrom\b)"),
    ("xss", r"(<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on\w+=|<img[^>]+src=)"),
    ("path-traversal", r"(\.\./|\.\.\\|%2e%2e)"),
    ("lfi/rfi", r"(/etc/passwd|/etc/shadow|/proc/self|boot\.ini|php://|data://|expect://|file://|https?://[^/]+/.*\.(txt|php)\?)"),
    ("command-injection", r"(;|\||`|\$\()\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|powershell)\b"),
    ("sensitive-file", r"(/\.env|/\.git/|/\.svn/|/\.htpasswd|/wp-config|/config\.php|/backup\.(zip|sql|tar)|\.bak$|/id_rsa)"),
    ("admin-probe", r"(/wp-login|/wp-admin|/phpmyadmin|/administrator|/admin(\b|/)|/manager/html|/cgi-bin/)"),
]
SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|acunetix|nessus|zgrab|nuclei|havij|burp|hydra)", re.I)


def analyse(lines):
    hits, per_ip, scanners, bad_status = [], defaultdict(Counter), set(), Counter()
    for line in lines:
        m = LINE.match(line)
        if not m:
            continue
        ip, method, path, status, ua = m.groups()
        target = urllib.parse.unquote(urllib.parse.unquote(path))
        found = [name for name, pat in RULES if re.search(pat, target, re.I)]
        if ua and SCANNER_UA.search(ua):
            found.append("scanner-useragent")
            scanners.add(ip)
        if status.startswith(("4", "5")):
            bad_status[ip] += 1
        for f in found:
            per_ip[ip][f] += 1
            hits.append({"ip": ip, "type": f, "path": path[:150], "status": int(status)})
    suspects = [{"ip": ip, "attacks": sum(c.values()), "types": dict(c), "error_responses": bad_status[ip]}
                for ip, c in sorted(per_ip.items(), key=lambda x: -sum(x[1].values()))]
    return {"total_hits": len(hits), "suspects": suspects, "scanner_ips": sorted(scanners), "hits": hits}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="weblog", description="Detect attacks in web server access logs.")
    ap.add_argument("logfile")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--details", action="store_true", help="print every matching request")
    a = ap.parse_args(argv)
    try:
        with open(a.logfile, "r", errors="replace") as f:
            r = analyse(f)
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(r, indent=2))
    else:
        print(f"Suspicious requests: {r['total_hits']}")
        for s in r["suspects"][:20]:
            types = ", ".join(f"{k}={v}" for k, v in s["types"].items())
            print(f"  {s['ip']:<40} {s['attacks']:>4}  [{types}]")
        if r["scanner_ips"]:
            print("Scanner user-agents from: " + ", ".join(r["scanner_ips"]))
        if a.details:
            for h in r["hits"]:
                print(f"  {h['ip']} {h['type']} {h['status']} {h['path']}")
    return 1 if r["total_hits"] else 0


if __name__ == "__main__":
    sys.exit(main())
