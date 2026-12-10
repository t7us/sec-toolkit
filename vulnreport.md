# `vulnreport` - Security Report Generator | مولّد التقارير الأمنية

**Category / الفئة:** Learning & Reporting | التعلّم والتقارير  
**Quick help / مساعدة سريعة:** `sectools info vulnreport` · `sectools info vulnreport --lang ar` · `vulnreport --help`

---

## English

### What it does

Turns the --json output of the scanners (codescan, secretscan, dockerscan, envcheck...) into a clean Markdown report sorted by severity, in English or Arabic. Also prints a ready bug-bounty finding template (EN/AR).

### Why it matters

A good report is what gets a vulnerability fixed (and paid). Saves time and keeps your reports consistent.

### Usage

- scan then report:

```bash
codescan . --json > f.json && vulnreport from-json f.json -o report.md
```

- Arabic report from several files:

```bash
vulnreport from-json a.json b.json --lang ar --author Thamer
```

- print an Arabic finding template:

```bash
vulnreport template --lang ar
```

### Notes and limits

The report lists what the tools found; verify each finding manually before sending it to anyone.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يحوّل مخرجات --json للأدوات (codescan وsecretscan وdockerscan وenvcheck...) إلى تقرير Markdown مرتب حسب الخطورة بالعربية أو الإنجليزية. ويطبع أيضاً قالب تقرير ثغرة جاهزاً لـ Bug Bounty (عربي/إنجليزي).

### الفائدة

التقرير الجيد هو ما يجعل الثغرة تُصلَح (وتُكافأ). يوفّر وقتك ويحافظ على اتساق تقاريرك.

### طريقة الاستخدام

- فحص ثم تقرير:

```bash
codescan . --json > f.json && vulnreport from-json f.json -o report.md
```

- تقرير عربي من عدة ملفات:

```bash
vulnreport from-json a.json b.json --lang ar --author Thamer
```

- طباعة قالب ثغرة بالعربية:

```bash
vulnreport template --lang ar
```

### ملاحظات وحدود

التقرير يسرد ما وجدته الأدوات؛ تحقق من كل نتيجة يدوياً قبل إرسالها لأي جهة.

</div>
