"""vulnreport - turn scanner JSON (codescan/secretscan/dockerscan/...) or a template into a Markdown report."""
import argparse
import datetime
import json
import sys

L = {
    "en": {"title": "Security Assessment Report", "summary": "Summary", "findings": "Findings", "severity": "Severity",
           "location": "Location", "desc": "Description", "fix": "Recommendation", "total": "Total findings",
           "date": "Date", "author": "Author", "none": "No findings."},
    "ar": {"title": "تقرير تقييم أمني", "summary": "الملخص", "findings": "النتائج", "severity": "الخطورة",
           "location": "الموقع", "desc": "الوصف", "fix": "التوصية", "total": "إجمالي النتائج",
           "date": "التاريخ", "author": "المُعِد", "none": "لا توجد نتائج."},
}
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def normalise(item):
    sev = str(item.get("severity", "info")).lower()
    loc = item.get("file", "")
    if loc and item.get("line"):
        loc += f":{item['line']}"
    return {"severity": sev if sev in ORDER else "info",
            "title": item.get("message") or item.get("issue") or item.get("type") or "Finding",
            "location": loc, "id": item.get("id", ""), "fix": item.get("fix", "")}


def render(items, title=None, author="", lang="en", today=None):
    t = L[lang]
    rows = sorted((normalise(i) for i in items), key=lambda r: (ORDER[r["severity"]], r["location"]))
    counts = {k: sum(1 for r in rows if r["severity"] == k) for k in ORDER}
    out = [f"# {title or t['title']}", "", f"**{t['date']}:** {today or datetime.date.today().isoformat()}"]
    if author:
        out.append(f"  \n**{t['author']}:** {author}")
    out += ["", f"## {t['summary']}", "", f"{t['total']}: **{len(rows)}**", "",
            f"| {t['severity']} | # |", "|---|---|"]
    out += [f"| {k.capitalize()} | {v} |" for k, v in counts.items() if v]
    out += ["", f"## {t['findings']}", ""]
    if not rows:
        out.append(t["none"])
    for n, r in enumerate(rows, 1):
        out += [f"### {n}. {r['title']}", "", f"- **{t['severity']}:** {r['severity'].capitalize()}"]
        if r["location"]:
            out.append(f"- **{t['location']}:** `{r['location']}`")
        if r["id"]:
            out.append(f"- **ID:** {r['id']}")
        if r["fix"]:
            out.append(f"- **{t['fix']}:** {r['fix']}")
        out.append("")
    return "\n".join(out)


TEMPLATE_EN = """# [Vulnerability title]

**Severity:** [Low/Medium/High/Critical]  **CVSS:** [vector and score]
**Asset / URL:** [affected target]  **Date found:** [date]

## Summary
[One paragraph: what is the issue and why it matters.]

## Steps to reproduce
1. [step]
2. [step]
3. [step]

## Proof of concept
[Request/response, screenshot, or short script. Use test accounts only.]

## Impact
[What an attacker could do; what data or functions are exposed.]

## Recommendation
[How to fix it.]

## References
- [CWE / OWASP / vendor advisory]
"""
TEMPLATE_AR = """# [عنوان الثغرة]

**الخطورة:** [منخفضة/متوسطة/عالية/حرجة]  **CVSS:** [المتجه والدرجة]
**الأصل / الرابط:** [الهدف المتأثر]  **تاريخ الاكتشاف:** [التاريخ]

## الملخص
[فقرة واحدة: ما هي المشكلة ولماذا هي مهمة.]

## خطوات إعادة الإنتاج
1. [خطوة]
2. [خطوة]
3. [خطوة]

## إثبات المفهوم
[طلب/استجابة أو لقطة شاشة أو سكربت قصير. استخدم حسابات تجريبية فقط.]

## الأثر
[ماذا يستطيع المهاجم أن يفعل وما البيانات أو الوظائف المكشوفة.]

## التوصية
[طريقة الإصلاح.]

## المراجع
- [CWE / OWASP / إشعار المورّد]
"""


def main(argv=None):
    ap = argparse.ArgumentParser(prog="vulnreport", description="Generate security reports.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("from-json", help="build a report from scanner --json output")
    s.add_argument("files", nargs="+"); s.add_argument("--title"); s.add_argument("--author", default="")
    s.add_argument("--lang", choices=["en", "ar"], default="en"); s.add_argument("-o", "--out")
    s = sub.add_parser("template", help="print a bug-bounty/pentest finding template")
    s.add_argument("--lang", choices=["en", "ar"], default="en")
    a = ap.parse_args(argv)
    if a.cmd == "template":
        print(TEMPLATE_AR if a.lang == "ar" else TEMPLATE_EN)
        return 0
    items = []
    try:
        for f in a.files:
            data = json.load(open(f, encoding="utf-8"))
            items += data if isinstance(data, list) else data.get("findings", [])
    except (OSError, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    md = render(items, a.title, a.author, a.lang)
    if a.out:
        open(a.out, "w", encoding="utf-8").write(md)
        print(f"wrote {a.out} ({len(items)} findings)")
    else:
        print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
