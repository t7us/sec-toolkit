"""cvss - CVSS v3.1 base score calculator for vulnerability reports."""
import argparse
import json
import math
import sys

W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
NAMES = {"AV": "Attack Vector", "AC": "Attack Complexity", "PR": "Privileges Required", "UI": "User Interaction",
         "S": "Scope", "C": "Confidentiality", "I": "Integrity", "A": "Availability"}


def roundup(x):
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def parse(vector):
    parts = vector.strip().split("/")
    if not parts[0].startswith("CVSS:3"):
        raise ValueError("vector must start with CVSS:3.1 (or CVSS:3.0)")
    m = dict(p.split(":", 1) for p in parts[1:])
    for k in NAMES:
        if k not in m:
            raise ValueError(f"missing metric {k}")
    return m


def score(vector):
    m = parse(vector)
    try:
        s = m["S"]
        iss = 1 - (1 - W["CIA"][m["C"]]) * (1 - W["CIA"][m["I"]]) * (1 - W["CIA"][m["A"]])
        impact = 6.42 * iss if s == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        expl = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * PR[s][m["PR"]] * W["UI"][m["UI"]]
    except KeyError as e:
        raise ValueError(f"invalid metric value: {e}")
    if impact <= 0:
        base = 0.0
    elif s == "U":
        base = roundup(min(impact + expl, 10))
    else:
        base = roundup(min(1.08 * (impact + expl), 10))
    sev = ("None" if base == 0 else "Low" if base < 4 else "Medium" if base < 7 else "High" if base < 9 else "Critical")
    return {"vector": vector, "base_score": base, "severity": sev,
            "exploitability": round(expl, 1), "impact": round(max(impact, 0), 1)}


def build(**kw):
    return "CVSS:3.1/" + "/".join(f"{k}:{kw[k]}" for k in NAMES)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cvss", description="CVSS v3.1 calculator.")
    ap.add_argument("vector", nargs="?", help="e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    for k, v in NAMES.items():
        ap.add_argument(f"--{k.lower()}", help=f"{v} (build a vector from parts)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        vec = a.vector
        if not vec:
            parts = {k: getattr(a, k.lower()) for k in NAMES}
            if not all(parts.values()):
                ap.error("give a vector or all of --av --ac --pr --ui --s --c --i --a")
            vec = build(**{k: v.upper() for k, v in parts.items()})
        r = score(vec)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(json.dumps(r, indent=2)) if a.json else print(f"{r['base_score']} ({r['severity']})  {r['vector']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
