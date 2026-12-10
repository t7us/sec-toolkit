"""hashtool - hash files, verify checksums, detect changes in a folder."""
import argparse
import hashlib
import json
import os
import sys


def file_hash(path, algo="sha256"):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot(root, algo="sha256"):
    out = {}
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x != ".git"]
        for fn in files:
            p = os.path.join(d, fn)
            out[os.path.relpath(p, root)] = file_hash(p, algo)
    return out


def diff(old, new):
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = sorted(k for k in set(old) & set(new) if old[k] != new[k])
    return added, removed, changed


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hashtool", description="File integrity tool.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("hash"); s.add_argument("file"); s.add_argument("-a", "--algo", default="sha256")
    s = sub.add_parser("verify"); s.add_argument("file"); s.add_argument("expected")
    s.add_argument("-a", "--algo", default="sha256")
    s = sub.add_parser("snapshot"); s.add_argument("dir"); s.add_argument("-o", "--out", default="manifest.json")
    s = sub.add_parser("diff"); s.add_argument("dir"); s.add_argument("manifest")
    a = ap.parse_args(argv)

    if a.cmd == "hash":
        print(f"{file_hash(a.file, a.algo)}  {a.file}")
        return 0
    if a.cmd == "verify":
        ok = file_hash(a.file, a.algo).lower() == a.expected.lower()
        print("OK - hash matches" if ok else "MISMATCH - file differs!")
        return 0 if ok else 1
    if a.cmd == "snapshot":
        data = snapshot(a.dir)
        with open(a.out, "w") as f:
            json.dump(data, f, indent=2)
        print(f"Saved {len(data)} file hashes to {a.out}")
        return 0
    with open(a.manifest) as f:
        old = json.load(f)
    added, removed, changed = diff(old, snapshot(a.dir))
    for k in added: print(f"+ added    {k}")
    for k in removed: print(f"- removed  {k}")
    for k in changed: print(f"~ modified {k}")
    print(f"{len(added)} added, {len(removed)} removed, {len(changed)} modified.")
    return 1 if (added or removed or changed) else 0


if __name__ == "__main__":
    sys.exit(main())
