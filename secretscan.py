"""secretscan - find leaked secrets in any codebase (language-agnostic)."""
import argparse
import json
import math
import os
import re
import sys

PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "GitHub Token": r"gh[pousr]_[A-Za-z0-9]{36,}",
    "Google API Key": r"AIza[0-9A-Za-z_\-]{35}",
    "Slack Token": r"xox[baprs]-[0-9A-Za-z\-]{10,}",
    "Telegram Bot Token": r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b",
    "Discord Bot Token": r"[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}",
    "Private Key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    "Anthropic/OpenAI Key": r"\bsk-[A-Za-z0-9_\-]{32,}",
    "Generic Secret Assignment":
        r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\b\s*[:=]\s*['\"][^'\"\s]{8,}['\"]",
}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "target", "dist", "build"}
MAX_SIZE = 1_000_000
IGNORE_MARK = "secretscan:ignore"  # add this text in a comment to skip a line


def entropy(s):
    if not s:
        return 0.0
    return -sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in set(s))


def scan_file(path):
    findings = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for no, line in enumerate(f, 1):
                if IGNORE_MARK in line:
                    continue
                for name, pat in PATTERNS.items():
                    m = re.search(pat, line)
                    if not m:
                        continue
                    if name == "Generic Secret Assignment":
                        val = re.search(r"['\"]([^'\"]+)['\"]", m.group(0)).group(1)
                        if entropy(val) < 3.0:
                            continue
                    findings.append({"file": path, "line": no, "type": name,
                                     "match": m.group(0)[:6] + "..."})
    except (UnicodeDecodeError, OSError):
        pass
    return findings


def scan_history(root):
    """Scan every line ever ADDED in git history (finds secrets that were later deleted)."""
    import subprocess
    cmd = ["git", "-C", root, "log", "-p", "--all", "--no-color", "-U0", "--format=@@commit %H"]
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if r.returncode != 0:
        raise RuntimeError("not a git repository (or git failed): " + r.stderr.strip())
    findings, commit, fname, seen = [], "", "", set()
    for line in r.stdout.splitlines():
        if line.startswith("@@commit "):
            commit = line.split()[1][:10]
        elif line.startswith("+++ "):
            fname = line[6:] if line.startswith("+++ b/") else line[4:]
        elif line.startswith("+") and IGNORE_MARK not in line:
            for name, pat in PATTERNS.items():
                m = re.search(pat, line)
                if not m:
                    continue
                if name == "Generic Secret Assignment":
                    val = re.search(r"['\"]([^'\"]+)['\"]", m.group(0)).group(1)
                    if entropy(val) < 3.0:
                        continue
                key = (fname, name, m.group(0))
                if key not in seen:
                    seen.add(key)
                    findings.append({"file": fname, "commit": commit, "type": name, "match": m.group(0)[:6] + "..."})
    return findings


def iter_files(root):
    if os.path.isfile(root):
        yield root
        return
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for fn in files:
            p = os.path.join(d, fn)
            try:
                if os.path.getsize(p) <= MAX_SIZE:
                    yield p
            except OSError:
                continue


def main(argv=None):
    ap = argparse.ArgumentParser(prog="secretscan", description="Scan for leaked secrets.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--fail", action="store_true", help="exit 1 if secrets found (CI)")
    ap.add_argument("--history", action="store_true", help="scan the whole git history, not just current files")
    a = ap.parse_args(argv)
    if a.history:
        try:
            results = scan_history(a.path)
        except RuntimeError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
    else:
        results = [f for p in iter_files(a.path) for f in scan_file(p)]
    if a.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        for r in results:
            where = f"{r['file']}@{r['commit']}" if "commit" in r else f"{r['file']}:{r['line']}"
            print(f"[!] {r['type']}: {where}  ({r['match']})")
        print(f"\n{len(results)} potential secret(s) found.")
    return 1 if (a.fail and results) else 0


if __name__ == "__main__":
    sys.exit(main())
