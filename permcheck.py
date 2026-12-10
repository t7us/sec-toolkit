"""permcheck - find dangerous file permissions (Linux/macOS/Android)."""
import argparse
import json
import os
import stat
import sys

SENSITIVE_NAMES = (".env", "id_rsa", "id_ed25519", "id_ecdsa", ".htpasswd", "credentials", ".pgpass", ".netrc")
SKIP_DIRS = {".git", "node_modules", "proc", "sys"}


def check_path(path, suid=False):
    issues = []
    try:
        st = os.lstat(path)
    except OSError:
        return issues
    mode, name = st.st_mode, os.path.basename(path)
    if stat.S_ISLNK(mode):
        return issues
    perm = stat.S_IMODE(mode)
    if stat.S_ISDIR(mode):
        if perm & 0o002 and not perm & stat.S_ISVTX:
            issues.append(("high", "world-writable directory without sticky bit", perm))
        if name == ".ssh" and perm & 0o077:
            issues.append(("high", ".ssh directory should be 700", perm))
        return issues
    if perm & 0o002:
        issues.append(("high", "world-writable file", perm))
    if name.startswith(SENSITIVE_NAMES) or name.endswith((".pem", ".key")):
        if perm & 0o077:
            issues.append(("high", "sensitive file readable by group/others (should be 600)", perm))
    if suid and perm & (stat.S_ISUID | stat.S_ISGID):
        issues.append(("medium", "SUID/SGID bit set", perm))
    if perm & 0o111 and perm & 0o020 and not perm & 0o002:
        issues.append(("low", "executable file writable by group", perm))
    return issues


def scan(root, suid=False):
    out = []
    paths = [root]
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        paths += [os.path.join(d, x) for x in dirs + files]
    for p in paths:
        for sev, msg, perm in check_path(p, suid):
            out.append({"severity": sev, "path": p, "issue": msg, "mode": oct(perm)})
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="permcheck", description="Find dangerous file permissions.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--suid", action="store_true", help="also report SUID/SGID files")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    res = scan(a.path, a.suid)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        for r in res:
            print(f"[{r['severity'].upper():<6}] {r['mode']} {r['path']}  - {r['issue']}")
        print(f"\n{len(res)} issue(s).")
    return 1 if any(r["severity"] == "high" for r in res) else 0


if __name__ == "__main__":
    sys.exit(main())
