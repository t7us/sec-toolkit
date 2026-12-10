# `urlcheck` - Phishing URL Checker | فاحص الروابط المشبوهة

**Category / الفئة:** Logs, Forensics & Threat Intel | السجلات والتحليل الجنائي واستخبارات التهديد  
**Quick help / مساعدة سريعة:** `sectools info urlcheck` · `sectools info urlcheck --lang ar` · `urlcheck --help`

---

## English

### What it does

Scores a URL offline by phishing heuristics: raw-IP hosts, punycode/look-alike characters, '@' tricks, shorteners, abused TLDs, brand names in subdomains of unrelated domains, suspicious keywords and very long URLs.

### Why it matters

Check a suspicious link safely without opening it. It also teaches the common phishing tricks.

### Usage

- score one URL:

```bash
urlcheck 'http://paypal.verify-account.evil.top/login'
```

- check many links from a file:

```bash
urlcheck -f links.txt --json
```

### Notes and limits

It never visits the URL and has no reputation database, so a clean result does not prove a link is safe. Always put the link in quotes in the shell.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يقيّم الرابط دون اتصال بمؤشرات التصيّد: مضيف بعنوان IP وpunycode وأحرف مشابهة وحيلة '@' والروابط المختصرة ونطاقات مستغلة وأسماء علامات تجارية داخل نطاقات فرعية لنطاقات غير مرتبطة وكلمات مشبوهة وروابط طويلة جداً.

### الفائدة

افحص رابطاً مشبوهاً بأمان دون فتحه. كما تتعلم منها حيل التصيّد الشائعة.

### طريقة الاستخدام

- تقييم رابط:

```bash
urlcheck 'http://paypal.verify-account.evil.top/login'
```

- فحص روابط كثيرة من ملف:

```bash
urlcheck -f links.txt --json
```

### ملاحظات وحدود

لا تزور الأداة الرابط ولا تملك قاعدة سمعة، فالنتيجة النظيفة لا تثبت أمان الرابط. ضع الرابط دائماً بين علامتي اقتباس في الطرفية.

</div>
