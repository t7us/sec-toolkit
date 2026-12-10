# `envcheck` - Secret Files vs Git | فحص ملفات الأسرار مع git

**Category / الفئة:** Code & Secrets | الكود والأسرار  
**Quick help / مساعدة سريعة:** `sectools info envcheck` · `sectools info envcheck --lang ar` · `envcheck --help`

---

## English

### What it does

Finds .env files, private keys and credential files and checks whether they are git-ignored and whether they were accidentally committed (tracked).

### Why it matters

The most common leak is committing a .env file. This catches it in seconds and tells you the exact fix.

### Usage

- check the current repository:

```bash
envcheck .
```

- check another project:

```bash
envcheck ~/projects/app --json
```

### Notes and limits

Files named `.env.example/.sample/.template` are skipped. If a secret was already committed, removing it from tracking is not enough: rotate it and clean the history.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يجد ملفات .env والمفاتيح الخاصة وملفات الاعتمادات ويتحقق هل هي مُتجاهَلة في .gitignore وهل رُفعت بالخطأ إلى git.

### الفائدة

أشهر تسريب هو رفع ملف .env بالخطأ. الأداة تكتشفه في ثوانٍ وتخبرك بالإصلاح المناسب.

### طريقة الاستخدام

- فحص المستودع الحالي:

```bash
envcheck .
```

- فحص مشروع آخر:

```bash
envcheck ~/projects/app --json
```

### ملاحظات وحدود

تُتجاهل الملفات المسماة `.env.example/.sample/.template`. إذا رُفع سر فعلاً فإزالته من التتبع لا تكفي: غيّره ونظّف التاريخ.

</div>
