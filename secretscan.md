# `secretscan` - Secret Scanner | كاشف الأسرار المسرّبة

**Category / الفئة:** Code & Secrets | الكود والأسرار  
**Quick help / مساعدة سريعة:** `sectools info secretscan` · `sectools info secretscan --lang ar` · `secretscan --help`

---

## English

### What it does

Scans files (and optionally the whole git history) for leaked API keys, tokens, private keys and hard-coded passwords: AWS, GitHub, Google, Slack, Telegram, Discord and generic secrets.

### Why it matters

A leaked key can be abused within minutes after a push. Finding it before publishing (or in old commits) lets you rotate it in time.

### Usage

- scan the current folder:

```bash
secretscan .
```

- also search deleted secrets in git history:

```bash
secretscan . --history
```

- JSON output; exit code 1 if found (for CI):

```bash
secretscan . --json --fail
```

### Notes and limits

Matches are masked in the output. Add `secretscan:ignore` in a comment to skip a line. If a secret is found, rotate it: deleting it from the code is not enough. Pattern-based, so it can miss custom formats or flag false positives.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يفحص الملفات (واختيارياً كامل تاريخ git) بحثاً عن مفاتيح API وتوكنات ومفاتيح خاصة وكلمات سر مكتوبة داخل الكود: AWS وGitHub وGoogle وSlack وTelegram وDiscord وأسرار عامة.

### الفائدة

المفتاح المسرّب قد يُستغل خلال دقائق من رفعه. اكتشافه قبل النشر (أو في الـ commits القديمة) يتيح لك تغييره في الوقت المناسب.

### طريقة الاستخدام

- فحص المجلد الحالي:

```bash
secretscan .
```

- البحث أيضاً عن أسرار محذوفة في تاريخ git:

```bash
secretscan . --history
```

- إخراج JSON وكود خروج 1 عند الاكتشاف (للـ CI):

```bash
secretscan . --json --fail
```

### ملاحظات وحدود

القيم المكتشفة تظهر مخفية جزئياً. أضف `secretscan:ignore` في تعليق لتجاهل سطر. إذا وُجد سر فغيّره فوراً: حذفه من الكود لا يكفي. الأداة تعتمد على أنماط، فقد تفوتها صيغ خاصة أو تعطي نتائج خاطئة أحياناً.

</div>
