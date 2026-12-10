"""envcheck - make sure .env / secret files are git-ignored and never committed."""
import argparse
import fnmatch
import json
import os
import subprocess
import sys

PATTERNS = (".env", ".env.*", "*.pem", "*.key", "id_rsa", "id_ed25519", "*.p12", "*.pfx", "credentials.json",
            "service-account*.json", ".npmrc", ".pypirc", ".netrc", "*.keystore")
EXAMPLES = (".example", ".sample", ".template", ".dist")
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__"}


def git(root, *args):
    r = subprocess.run(["git", "-C", root, *args], capture_output=True, text=True)
    return r.returncode, r.stdout


def find_secret_files(root):
    out = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for fn in files:
            if any(fnmatch.fnmatch(fn, p) for p in PATTERNS) and not fn.endswith(EXAMPLES):
                out.append(os.path.relpath(os.path.join(d, fn), root))
    return sorted(out)


def non_empty_keys(path):
    n = 0
    try:
        for line in open(path, encoding="utf-8", errors="ignore"):
            if "=" in line and not line.lstrip().startswith("#") and line.split("=", 1)[1].strip():
                n += 1
    except OSError:
        pass
    return n


def check(root):
    findings = []
    in_git = git(root, "rev-parse", "--is-inside-work-tree")[0] == 0
    tracked = set(git(root, "ls-files")[1].splitlines()) if in_git else set()
    for rel in find_secret_files(root):
        if rel in tracked:
            findings.append({"severity": "high", "file": rel, "issue": "secret file is TRACKED by git",
                             "fix": f"git rm --cached {rel}  then add it to .gitignore and rotate the secrets"})
        elif in_git and git(root, "check-ignore", "-q", rel)[0] != 0:
            findings.append({"severity": "medium", "file": rel, "issue": "secret file is not in .gitignore",
                             "fix": f"add '{os.path.basename(rel)}' to .gitignore"})
        elif not in_git:
            findings.append({"severity": "low", "file": rel, "issue": "not a git repo: cannot verify ignore status", "fix": "init git and add to .gitignore"})
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser(prog="envcheck", description="Check secret files vs git.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    res = check(a.path)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        for r in res:
            print(f"[{r['severity'].upper():<6}] {r['file']}: {r['issue']}\n           fix: {r['fix']}")
        print(f"\n{len(res)} issue(s)." if res else "all secret files look safe.")
    return 1 if any(r["severity"] == "high" for r in res) else 0


if __name__ == "__main__":
    sys.exit(main())
