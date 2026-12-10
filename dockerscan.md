# `dockerscan` - Docker Misconfiguration Scanner | فاحص أخطاء إعداد Docker

**Category / الفئة:** Code & Secrets | الكود والأسرار  
**Quick help / مساعدة سريعة:** `sectools info dockerscan` · `sectools info dockerscan --lang ar` · `dockerscan --help`

---

## English

### What it does

Audits Dockerfiles and docker-compose files: unpinned images, running as root, secrets in ENV/ARG, curl|sh, privileged containers, mounted Docker socket, exposed database ports.

### Why it matters

Container misconfigurations are an easy path to host takeover. This finds them before deployment.

### Usage

- find and scan all Docker files:

```bash
dockerscan .
```

- scan one file:

```bash
dockerscan docker-compose.yml --json
```

### Notes and limits

Line-based checks, no YAML parser: unusual formatting may be missed. Review the findings in context.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يراجع ملفات Dockerfile وdocker-compose: صور بلا إصدار محدد وتشغيل بصلاحية root وأسرار داخل ENV/ARG وأمر curl|sh وحاويات privileged وربط docker.sock وفتح منافذ قواعد البيانات.

### الفائدة

أخطاء إعداد الحاويات طريق سهل للسيطرة على السيرفر. الأداة تكتشفها قبل النشر.

### طريقة الاستخدام

- إيجاد وفحص كل ملفات Docker:

```bash
dockerscan .
```

- فحص ملف واحد:

```bash
dockerscan docker-compose.yml --json
```

### ملاحظات وحدود

الفحص سطري بدون محلل YAML، فقد يفوته تنسيق غير معتاد. راجع النتائج في سياقها.

</div>
