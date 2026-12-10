# `depscan` - Dependency Vulnerability Scanner | فاحص ثغرات المكتبات

**Category / الفئة:** Code & Secrets | الكود والأسرار  
**Quick help / مساعدة سريعة:** `sectools info depscan` · `sectools info depscan --lang ar` · `depscan --help`

---

## English

### What it does

Checks the dependencies of your project (requirements.txt, package.json, package-lock.json, go.mod) against the OSV vulnerability database and lists known vulnerabilities.

### Why it matters

Most real-world breaches come from outdated libraries. Know which of your dependencies are vulnerable before attackers do.

### Usage

- scan all dependency files under the folder:

```bash
depscan .
```

- scan one file, JSON output:

```bash
depscan requirements.txt --json
```

### Notes and limits

Needs internet access. Only package names and versions are sent to api.osv.dev. Only pinned versions are checked (`==`, exact versions in package.json, lock files).

### Legal notice

Use it only on systems you own or have explicit written permission to test.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يفحص مكتبات مشروعك (requirements.txt وpackage.json وpackage-lock.json وgo.mod) مقابل قاعدة بيانات الثغرات OSV ويعرض الثغرات المعروفة.

### الفائدة

أغلب الاختراقات الفعلية تأتي من مكتبات قديمة. اعرف أي مكتبة عندك فيها ثغرة قبل أن يعرفها المهاجمون.

### طريقة الاستخدام

- فحص كل ملفات المكتبات في المجلد:

```bash
depscan .
```

- فحص ملف واحد بإخراج JSON:

```bash
depscan requirements.txt --json
```

### ملاحظات وحدود

يحتاج اتصالاً بالإنترنت. يُرسل فقط أسماء المكتبات وإصداراتها إلى api.osv.dev. تُفحص الإصدارات المحددة فقط (`==` وإصدارات دقيقة في package.json وملفات lock).

### تنبيه قانوني

استخدمها فقط على أنظمة تملكها أو لديك إذن كتابي صريح باختبارها.

</div>
