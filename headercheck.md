# `headercheck` - HTTP Security Headers Auditor | مدقق هيدرز أمان HTTP

**Category / الفئة:** Network & Web | الشبكات والويب  
**Quick help / مساعدة سريعة:** `sectools info headercheck` · `sectools info headercheck --lang ar` · `headercheck --help`

---

## English

### What it does

Fetches a site and grades its security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP) and shows technology leaks such as Server / X-Powered-By.

### Why it matters

Security headers are a cheap, effective defence against XSS, clickjacking and downgrade attacks. You get a score and the exact header to add.

### Usage

- audit a site:

```bash
headercheck https://example.com
```

- JSON output:

```bash
headercheck example.com --json
```

### Notes and limits

Sends one normal GET request. A missing header is not always a vulnerability: judge it in context. Use it only on systems you own or have explicit written permission to test.

### Legal notice

Use it only on systems you own or have explicit written permission to test.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يجلب الموقع ويقيّم هيدرز الأمان فيه (HSTS وCSP وX-Frame-Options وX-Content-Type-Options وReferrer-Policy وPermissions-Policy وCOOP) ويُظهر تسريب التقنية مثل Server وX-Powered-By.

### الفائدة

هيدرز الأمان دفاع رخيص وفعّال ضد XSS وClickjacking وهجمات خفض الأمان. تحصل على درجة والهيدر المطلوب إضافته.

### طريقة الاستخدام

- تدقيق موقع:

```bash
headercheck https://example.com
```

- إخراج JSON:

```bash
headercheck example.com --json
```

### ملاحظات وحدود

يرسل طلب GET عادياً واحداً. غياب هيدر لا يعني دائماً وجود ثغرة: قيّمه حسب السياق. استخدمها فقط على أنظمة تملكها أو لديك إذن كتابي صريح باختبارها.

### تنبيه قانوني

استخدمها فقط على أنظمة تملكها أو لديك إذن كتابي صريح باختبارها.

</div>
