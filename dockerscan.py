"""dockerscan - find security misconfigurations in Dockerfiles and docker-compose files."""
import argparse
import json
import os
import re
import sys

SECRET_WORDS = r"(password|passwd|secret|token|api[_-]?key|private[_-]?key)"


def scan_dockerfile(text):
    out, has_user, has_health, user_root = [], False, False, False
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        up = line.upper()
        if up.startswith("FROM "):
            img = line.split()[1]
            if img.lower() != "scratch" and (":" not in img or img.endswith(":latest")) and "@sha256" not in img:
                out.append(("medium", no, f"image '{img}' is unpinned (:latest/no tag)", "Pin a specific version or digest"))
        if up.startswith("USER "):
            has_user = True
            user_root = line.split()[1].lower() in ("root", "0")
        if up.startswith("HEALTHCHECK"):
            has_health = True
        if up.startswith("ADD ") and not re.search(r"\.(tar|tgz|gz|xz|bz2)\b", line):
            out.append(("low", no, "ADD used instead of COPY", "Use COPY unless extracting archives"))
        if re.search(r"(curl|wget)[^|]*\|\s*(sudo\s+)?(sh|bash)", line):
            out.append(("high", no, "pipes a downloaded script into a shell", "Download, verify checksum, then run"))
        if re.match(r"(ENV|ARG)\s+\S*" + SECRET_WORDS, line, re.I) and "=" in line:
            out.append(("high", no, "secret stored in ENV/ARG (kept in image layers)", "Use runtime secrets / BuildKit secrets"))
        if re.search(r"chmod\s+(-R\s+)?0?777", line):
            out.append(("medium", no, "chmod 777", "Use least-privilege permissions"))
        if re.search(r"\bsudo\b", line) and up.startswith("RUN"):
            out.append(("low", no, "sudo used inside the image", "Not needed in build steps"))
        if up.startswith("EXPOSE") and re.search(r"\b(22|23|3389)\b", line):
            out.append(("medium", no, "exposes remote-admin port (22/23/3389)", "Do not run SSH inside containers"))
    if not has_user or user_root:
        out.append(("high", 0, "container runs as root (no non-root USER)", "Add `USER appuser` after creating the user"))
    if not has_health:
        out.append(("low", 0, "no HEALTHCHECK defined", "Add a HEALTHCHECK instruction"))
    return out


def scan_compose(text):
    out = []
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if re.match(r"privileged:\s*true", line):
            out.append(("high", no, "privileged container", "Remove privileged; add only needed capabilities"))
        if re.match(r"network_mode:\s*[\"']?host", line):
            out.append(("medium", no, "host network mode", "Use a user-defined network"))
        if "docker.sock" in line:
            out.append(("high", no, "Docker socket mounted (container can control the host)", "Avoid mounting /var/run/docker.sock"))
        if re.match(r"-\s*[\"']?(/|/etc|/root|/home)[\"']?:", line):
            out.append(("high", no, "sensitive host directory mounted", "Mount only the specific path needed"))
        if re.match(r"-\s*[\"']?(\d+:)?(3306|5432|6379|27017|9200)(:\d+)?[\"']?$", line) or re.match(r"-\s*[\"']?0\.0\.0\.0:", line):
            out.append(("medium", no, "database/service port published on all interfaces", "Bind to 127.0.0.1"))
        if re.match(r"(\w*" + SECRET_WORDS + r"\w*)\s*[:=]\s*\S{4,}", line, re.I) or re.match(r"-\s*\w*" + SECRET_WORDS + r"\w*=\S{4,}", line, re.I):
            out.append(("high", no, "hard-coded secret in compose file", "Use env_file / Docker secrets"))
        if re.match(r"cap_add:", line) or re.match(r"-\s*SYS_ADMIN", line):
            out.append(("medium", no, "extra Linux capabilities", "Drop unneeded capabilities"))
    return out


def scan_file(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()
    name = os.path.basename(path).lower()
    res = scan_dockerfile(text) if "dockerfile" in name else scan_compose(text) if name.endswith((".yml", ".yaml")) else []
    return [{"severity": s, "file": path, "line": n, "message": m, "fix": fx} for s, n, m, fx in res]


def find_targets(root):
    if os.path.isfile(root):
        return [root]
    found = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in {".git", "node_modules", "venv"}]
        for fn in files:
            l = fn.lower()
            if "dockerfile" in l or l.startswith(("docker-compose", "compose")) and l.endswith((".yml", ".yaml")):
                found.append(os.path.join(d, fn))
    return found


def main(argv=None):
    ap = argparse.ArgumentParser(prog="dockerscan", description="Scan Dockerfiles / compose files.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    res = [r for p in find_targets(a.path) for r in scan_file(p)]
    order = {"high": 0, "medium": 1, "low": 2}
    res.sort(key=lambda r: (order[r["severity"]], r["file"], r["line"]))
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        for r in res:
            print(f"[{r['severity'].upper():<6}] {r['file']}:{r['line']}  {r['message']}\n           fix: {r['fix']}")
        print(f"\n{len(res)} issue(s).")
    return 1 if any(r["severity"] == "high" for r in res) else 0


if __name__ == "__main__":
    sys.exit(main())
