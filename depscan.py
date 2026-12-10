"""depscan - check project dependencies for known vulnerabilities using the OSV database (osv.dev).

Reads requirements.txt, package.json, package-lock.json and go.mod. Sends only package names and versions.
"""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

OSV = "https://api.osv.dev"


def parse_requirements(text):
    out = []
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.\-+!]+)", line)
        if m:
            out.append(("PyPI", m.group(1), m.group(2)))
    return out


def parse_package_json(text):
    data = json.loads(text)
    out = []
    for sect in ("dependencies", "devDependencies"):
        for name, spec in data.get(sect, {}).items():
            m = re.match(r"^[\^~]?(\d+\.\d+\.\d+(?:[-+][\w.]+)?)$", str(spec).strip())
            if m:
                out.append(("npm", name, m.group(1)))
    return out


def parse_package_lock(text):
    data = json.loads(text)
    out = []
    for path, meta in data.get("packages", {}).items():
        if path.startswith("node_modules/") and meta.get("version"):
            out.append(("npm", path.rsplit("node_modules/", 1)[1], meta["version"]))
    return out


def parse_go_mod(text):
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+v([\w.\-+]+)", line)
        if m and not line.strip().startswith(("module", "go ")):
            out.append(("Go", m.group(1), m.group(2)))
    return out


PARSERS = {"requirements.txt": parse_requirements, "package.json": parse_package_json,
           "package-lock.json": parse_package_lock, "go.mod": parse_go_mod}


def collect(path):
    files = [path] if os.path.isfile(path) else []
    if not files:
        for d, dirs, fs in os.walk(path):
            dirs[:] = [x for x in dirs if x not in {".git", "node_modules", "venv", ".venv"}]
            files += [os.path.join(d, f) for f in fs if f in PARSERS]
    deps = {}
    for f in files:
        parser = PARSERS.get(os.path.basename(f))
        if parser:
            with open(f, encoding="utf-8", errors="replace") as fh:
                for eco, name, ver in parser(fh.read()):
                    deps.setdefault((eco, name, ver), f)
    return deps


def _post(url, body, timeout):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def query_osv(deps, timeout=20):
    base = os.environ.get("OSV_API_URL", OSV).rstrip("/")
    keys = list(deps)
    findings = []
    for i in range(0, len(keys), 500):
        chunk = keys[i:i + 500]
        body = {"queries": [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in chunk]}
        for key, res in zip(chunk, _post(base + "/v1/querybatch", body, timeout).get("results", [])):
            for v in res.get("vulns", []):
                findings.append({"ecosystem": key[0], "package": key[1], "version": key[2], "id": v["id"],
                                 "file": deps[key], "url": f"https://osv.dev/vulnerability/{v['id']}"})
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser(prog="depscan", description="Scan dependencies for known vulnerabilities (OSV).")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--timeout", type=float, default=20)
    a = ap.parse_args(argv)
    try:
        deps = collect(a.path)
        if not deps:
            print("no pinned dependencies found (need requirements.txt with ==, package.json with exact versions, package-lock.json or go.mod).")
            return 0
        res = query_osv(deps, a.timeout)
    except (urllib.error.URLError, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        for r in res:
            print(f"[VULN] {r['package']}=={r['version']} ({r['ecosystem']})  {r['id']}  {r['url']}")
        print(f"\n{len(deps)} dependencies checked, {len(res)} known vulnerabilit{'y' if len(res) == 1 else 'ies'}.")
    return 1 if res else 0


if __name__ == "__main__":
    sys.exit(main())
