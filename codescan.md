# `codescan` - Risky Code Scanner | فاحص الكود الخطِر

**Category / الفئة:** Code & Secrets | الكود والأسرار  
**Quick help / مساعدة سريعة:** `sectools info codescan` · `sectools info codescan --lang ar` · `codescan --help`

---

## English

### What it does

Static scan for dangerous code patterns in Python, JavaScript/TypeScript, Go, Rust, PHP, Java and Ruby: eval/exec, shell injection, unsafe deserialization, SQL built by string concatenation, weak hashes, disabled TLS verification, hard-coded credentials.

### Why it matters

Catches common vulnerabilities early, explains each one and suggests a fix. Good for learning secure coding and for quick pre-commit triage.

### Usage

- scan a project:

```bash
codescan ./app
```

- hide low-severity findings:

```bash
codescan . --min-severity medium
```

- fail the CI build on high findings:

```bash
codescan . --fail-on high
```

### Notes and limits

Heuristic (regex-based), line by line: it does not track data flow, so expect false positives and misses. It complements, not replaces, code review and a full SAST tool. Skip a line with `codescan:ignore`.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

فحص ثابت لأنماط الكود الخطرة في Python وJavaScript/TypeScript وGo وRust وPHP وJava وRuby: eval وexec وحقن الأوامر والتسلسل غير الآمن وبناء SQL بالدمج النصي والتجزئة الضعيفة وتعطيل التحقق من TLS وكلمات السر المكتوبة في الكود.

### الفائدة

يكتشف الثغرات الشائعة مبكراً ويشرح كل واحدة ويقترح الإصلاح. مناسب لتعلّم البرمجة الآمنة وللفحص السريع قبل الـ commit.

### طريقة الاستخدام

- فحص مشروع:

```bash
codescan ./app
```

- إخفاء النتائج منخفضة الخطورة:

```bash
codescan . --min-severity medium
```

- إفشال بناء الـ CI عند وجود نتائج عالية:

```bash
codescan . --fail-on high
```

### ملاحظات وحدود

الفحص تقريبي (أنماط نصية) سطراً بسطر ولا يتتبع تدفق البيانات، فتوقع نتائج خاطئة وأخرى فائتة. يكمّل مراجعة الكود وأدوات SAST الكاملة ولا يحل محلها. تجاهل سطراً بـ `codescan:ignore`.

</div>
