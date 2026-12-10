# `iocextract` - IOC Extractor | مستخرج مؤشرات الاختراق

**Category / الفئة:** Logs, Forensics & Threat Intel | السجلات والتحليل الجنائي واستخبارات التهديد  
**Quick help / مساعدة سريعة:** `sectools info iocextract` · `sectools info iocextract --lang ar` · `iocextract --help`

---

## English

### What it does

Extracts indicators of compromise from text, logs, reports or binaries: URLs, IPv4 addresses, domains, emails, MD5/SHA-1/SHA-256 hashes and CVE ids. Can extract printable strings from binaries and defang output.

### Why it matters

Turns a messy malware report, phishing email or log into a clean list you can block or hunt for. Strings mode gives quick static triage of a suspicious file without running it.

### Usage

- extract from a text file:

```bash
iocextract report.txt
```

- strings of a binary, public IPs only:

```bash
iocextract sample.bin --strings --public-only
```

- safe-to-share output (hxxp, [.]):

```bash
iocextract report.txt --defang
```

### Notes and limits

Never execute a suspicious file: this tool only reads bytes. Extracted indicators can include false positives (e.g. version numbers that look like IPs).

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يستخرج مؤشرات الاختراق من نصوص وسجلات وتقارير وملفات ثنائية: روابط وعناوين IPv4 ونطاقات وبريد وتجزئات MD5/SHA-1/SHA-256 ومعرّفات CVE. ويستخرج النصوص المقروءة من الملفات الثنائية ويعطّل الروابط (defang) للمشاركة الآمنة.

### الفائدة

يحوّل تقرير برمجية خبيثة أو بريد تصيّد أو سجلاً فوضوياً إلى قائمة نظيفة يمكنك حظرها أو البحث عنها. وضع strings يعطي فحصاً ثابتاً سريعاً لملف مشبوه دون تشغيله.

### طريقة الاستخدام

- استخراج من ملف نصي:

```bash
iocextract report.txt
```

- نصوص ملف ثنائي مع العناوين العامة فقط:

```bash
iocextract sample.bin --strings --public-only
```

- إخراج آمن للمشاركة (hxxp و[.]):

```bash
iocextract report.txt --defang
```

### ملاحظات وحدود

لا تشغّل ملفاً مشبوهاً أبداً: الأداة تقرأ البايتات فقط. قد تشمل المؤشرات نتائج خاطئة (مثل أرقام إصدارات تشبه عناوين IP).

</div>
