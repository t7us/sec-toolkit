#!/usr/bin/env python3
"""Generate docs/<tool>.md, docs/README.md and the tool tables in README.md from sectools.info.

Usage: PYTHONPATH=src python scripts/gen_docs.py          # write files
       PYTHONPATH=src python scripts/gen_docs.py --check  # exit 1 if generated files are out of date
"""
import os
import sys

from sectools.info import AUTH_AR, AUTH_EN, CATEGORIES, TOOLS_INFO

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BEGIN, END = "<!-- TOOLS:BEGIN -->", "<!-- TOOLS:END -->"


def tool_doc(t):
    cat_en, cat_ar = CATEGORIES[t["category"]]
    ex_en = "\n".join(f"- {e}:\n\n```bash\n{c}\n```\n" for c, e, _ in t["examples"])
    ex_ar = "\n".join(f"- {a}:\n\n```bash\n{c}\n```\n" for c, _, a in t["examples"])
    legal_en = f"\n### Legal notice\n\n{AUTH_EN}\n" if t["active"] else ""
    legal_ar = f"\n### تنبيه قانوني\n\n{AUTH_AR}\n" if t["active"] else ""
    return f"""# `{t['name']}` - {t['en_title']} | {t['ar_title']}

**Category / الفئة:** {cat_en} | {cat_ar}  
**Quick help / مساعدة سريعة:** `sectools info {t['name']}` · `sectools info {t['name']} --lang ar` · `{t['name']} --help`

---

## English

### What it does

{t['en_what']}

### Why it matters

{t['en_benefit']}

### Usage

{ex_en}
### Notes and limits

{t['en_notes']}
{legal_en}
---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

{t['ar_what']}

### الفائدة

{t['ar_benefit']}

### طريقة الاستخدام

{ex_ar}
### ملاحظات وحدود

{t['ar_notes']}
{legal_ar}
</div>
"""


def index_doc():
    out = ["# Tools index | فهرس الأدوات\n"]
    for key, (en, ar) in CATEGORIES.items():
        out.append(f"## {en} | {ar}\n\n| Tool | English | العربية |\n|---|---|---|")
        for t in TOOLS_INFO:
            if t["category"] == key:
                out.append(f"| [`{t['name']}`]({t['name']}.md) | {t['en_title']} | {t['ar_title']} |")
        out.append("")
    return "\n".join(out)


def readme_table():
    out = []
    for key, (en, ar) in CATEGORIES.items():
        out.append(f"### {en} | {ar}\n\n| Tool | What it does | الوصف |\n|---|---|---|")
        for t in TOOLS_INFO:
            if t["category"] == key:
                short_en = t["en_what"].split(". ")[0].rstrip(".") + "."
                short_ar = t["ar_what"].split(". ")[0].rstrip(".") + "."
                out.append(f"| [`{t['name']}`](docs/{t['name']}.md) | {short_en} | {short_ar} |")
        out.append("")
    return "\n".join(out)


def build():
    files = {os.path.join("docs", t["name"] + ".md"): tool_doc(t) for t in TOOLS_INFO}
    files[os.path.join("docs", "README.md")] = index_doc()
    readme_path = os.path.join(ROOT, "README.md")
    with open(readme_path, encoding="utf-8") as f:
        readme = f.read()
    a, b = readme.index(BEGIN) + len(BEGIN), readme.index(END)
    files["README.md"] = readme[:a] + "\n\n" + readme_table() + "\n" + readme[b:]
    return files


def main():
    files, check = build(), "--check" in sys.argv
    stale = []
    for rel, text in files.items():
        path = os.path.join(ROOT, rel)
        old = open(path, encoding="utf-8").read() if os.path.exists(path) else None
        if old != text:
            stale.append(rel)
            if not check:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
    if check:
        if stale:
            print("out of date (run: PYTHONPATH=src python scripts/gen_docs.py): " + ", ".join(stale))
            return 1
        print("docs are up to date.")
        return 0
    print(f"generated {len(files)} files ({len(stale)} changed).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
