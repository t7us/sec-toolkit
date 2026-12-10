"""codescan - lightweight static scan for risky code patterns across several languages.

This is a heuristic scanner for learning and quick triage; it does not replace a full SAST tool.
"""
import argparse
import json
import os
import re
import sys

EXT_LANG = {".py": "python", ".js": "js", ".mjs": "js", ".jsx": "js", ".ts": "js", ".tsx": "js",
            ".go": "go", ".rs": "rust", ".php": "php", ".java": "java", ".rb": "ruby"}

# (id, languages or None for all, regex, severity, message, fix)
RULES = [
    ("PY001", {"python"}, r"\beval\s*\(", "high", "Use of eval()", "Use ast.literal_eval or explicit parsing"),  # codescan:ignore
    ("PY002", {"python"}, r"\bexec\s*\(", "high", "Use of exec()", "Avoid dynamic code execution"),  # codescan:ignore
    ("PY003", {"python"}, r"subprocess\.\w+\(.*shell\s*=\s*True", "high", "subprocess with shell=True",
     "Pass a list of args and keep shell=False"),
    ("PY004", {"python"}, r"\bos\.system\s*\(", "high", "os.system() runs a shell command", "Use subprocess.run([...])"),  # codescan:ignore
    ("PY005", {"python"}, r"\bpickle\.loads?\s*\(", "high", "Unsafe deserialization (pickle)", "Use JSON for untrusted data"),
    ("PY006", {"python"}, r"\byaml\.load\s*\((?!.*Loader\s*=\s*yaml\.SafeLoader)", "medium",
     "yaml.load without SafeLoader", "Use yaml.safe_load"),
    ("PY007", {"python"}, r"verify\s*=\s*False", "medium", "TLS verification disabled", "Keep certificate verification on"),
    ("PY008", {"python"}, r"hashlib\.(md5|sha1)\s*\(", "medium", "Weak hash (MD5/SHA-1)", "Use SHA-256+ (or bcrypt/argon2 for passwords)"),
    ("PY009", {"python"}, r"\brandom\.(random|randint|choice)\s*\(.*(token|password|secret|key)", "medium",
     "Non-cryptographic RNG for secrets", "Use the secrets module"),
    ("PY010", {"python"}, r"app\.run\(.*debug\s*=\s*True", "medium", "Flask debug mode enabled", "Disable debug in production"),
    ("JS001", {"js"}, r"\beval\s*\(", "high", "Use of eval()", "Avoid eval; parse data explicitly"),  # codescan:ignore
    ("JS002", {"js"}, r"\.innerHTML\s*=", "medium", "Assigning innerHTML (XSS risk)", "Use textContent or sanitize input"),
    ("JS003", {"js"}, r"document\.write\s*\(", "medium", "document.write (XSS risk)", "Use DOM APIs"),
    ("JS004", {"js"}, r"child_process.*\bexec\s*\(|\bexec\s*\(\s*[`'\"].*\$\{", "high", "Shell command execution", "Use execFile with an args array"),
    ("JS005", {"js"}, r"dangerouslySetInnerHTML", "medium", "React dangerouslySetInnerHTML", "Sanitize HTML before rendering"),
    ("JS006", {"js"}, r"rejectUnauthorized\s*:\s*false", "medium", "TLS verification disabled", "Keep certificate verification on"),
    ("JS007", {"js"}, r"Math\.random\(\).*(token|password|secret|key)", "medium", "Math.random for secrets", "Use crypto.randomBytes"),
    ("GO001", {"go"}, r"InsecureSkipVerify\s*:\s*true", "medium", "TLS verification disabled", "Remove InsecureSkipVerify"),
    ("GO002", {"go"}, r"exec\.Command\(\s*\"(sh|bash|cmd)\"", "high", "Shell command execution", "Call the binary directly with args"),
    ("GO003", {"go"}, r"\"crypto/(md5|sha1)\"", "medium", "Weak hash import", "Use crypto/sha256"),
    ("RS001", {"rust"}, r"\bunsafe\s*\{", "low", "unsafe block", "Document and minimise unsafe usage"),
    ("RS002", {"rust"}, r"Command::new\(\s*\"(sh|bash|cmd)\"", "high", "Shell command execution", "Call the binary directly"),
    ("PH001", {"php"}, r"\b(eval|system|shell_exec|passthru|exec)\s*\(", "high", "Command/code execution function", "Avoid or strictly validate input"),
    ("PH002", {"php"}, r"mysql_query\s*\(", "high", "Deprecated mysql_* API (SQL injection prone)", "Use PDO prepared statements"),
    ("JV001", {"java"}, r"Runtime\.getRuntime\(\)\.exec\(", "high", "Shell command execution", "Use ProcessBuilder with args"),
    ("JV002", {"java"}, r"MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\"", "medium", "Weak hash", "Use SHA-256+"),
    ("RB001", {"ruby"}, r"\b(eval|system|exec)\s*\(|`.*#\{", "high", "Command/code execution", "Avoid dynamic execution"),
    ("ALL01", None, r"(?i)(select|insert|update|delete)\s.+\s(from|into|set|where)\s.*(\+|%s|\{\}|\$\{|f\"|f')",
     "high", "SQL built with string concatenation/formatting (SQL injection)", "Use parameterized queries"),
    ("ALL02", None, r"(?i)\b(password|passwd|secret|api[_-]?key)\b\s*=\s*['\"][^'\"]{6,}['\"]", "high",
     "Hard-coded credential", "Load secrets from environment or a vault"),
    ("ALL03", None, r"(?i)\bhttp://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)", "low", "Plain HTTP URL", "Prefer HTTPS"),
]
IGNORE_MARK = "codescan:ignore"  # add this text in a comment to skip a line
SEV_ORDER = {"low": 1, "medium": 2, "high": 3}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "target", "dist", "build", "vendor"}


def scan_file(path):
    lang = EXT_LANG.get(os.path.splitext(path)[1].lower())
    if not lang:
        return []
    out = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for no, line in enumerate(f, 1):
                s = line.strip()
                if s.startswith(("#", "//", "*", "/*")) or IGNORE_MARK in line:
                    continue
                for rid, langs, pat, sev, msg, fix in RULES:
                    if (langs is None or lang in langs) and re.search(pat, line):
                        out.append({"id": rid, "severity": sev, "file": path, "line": no,
                                    "message": msg, "fix": fix, "code": s[:120]})
    except (UnicodeDecodeError, OSError):
        pass
    return out


def scan(root):
    paths = [root] if os.path.isfile(root) else []
    if not paths:
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            paths.extend(os.path.join(d, fn) for fn in files)
    return [f for p in paths for f in scan_file(p)]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="codescan", description="Static scan for risky code patterns.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--min-severity", choices=list(SEV_ORDER), default="low")
    ap.add_argument("--fail-on", choices=list(SEV_ORDER), help="exit 1 if a finding at or above this level exists")
    a = ap.parse_args(argv)
    res = [r for r in scan(a.path) if SEV_ORDER[r["severity"]] >= SEV_ORDER[a.min_severity]]
    res.sort(key=lambda r: (-SEV_ORDER[r["severity"]], r["file"], r["line"]))
    if a.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        for r in res:
            print(f"[{r['severity'].upper():<6}] {r['id']} {r['file']}:{r['line']}  {r['message']}")
            print(f"           fix: {r['fix']}")
        counts = {k: sum(1 for r in res if r["severity"] == k) for k in ("high", "medium", "low")}
        print(f"\n{len(res)} finding(s): {counts['high']} high, {counts['medium']} medium, {counts['low']} low")
    if a.fail_on and any(SEV_ORDER[r["severity"]] >= SEV_ORDER[a.fail_on] for r in res):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
