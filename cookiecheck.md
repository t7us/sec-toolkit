# `cookiecheck` - Cookie Security Auditor | مدقق أمان الكوكيز

**Category / الفئة:** Network & Web | الشبكات والويب  
**Quick help / مساعدة سريعة:** `sectools info cookiecheck` · `sectools info cookiecheck --lang ar` · `cookiecheck --help`

---

## English

### What it does

Reads the Set-Cookie headers of a site and checks the Secure, HttpOnly and SameSite flags, with stricter rules for session-like cookies and the __Host- prefix.

### Why it matters

Weak cookie flags allow session theft (XSS) and CSRF. This shows exactly which cookie needs which flag.

### Usage

- audit cookies set on the first request:

```bash
cookiecheck https://example.com
```

### Notes and limits

Only sees cookies set on that single request (not after login). Over plain http the Secure check is skipped. Use it only on systems you own or have explicit written permission to test.

### Legal notice

Use it only on systems you own or have explicit written permission to test.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يقرأ هيدرز Set-Cookie للموقع ويفحص خصائص Secure وHttpOnly وSameSite بصرامة أكبر لكوكيز الجلسات وبادئة __Host-.

### الفائدة

ضعف خصائص الكوكيز يسمح بسرقة الجلسات (XSS) وهجمات CSRF. الأداة تبيّن أي كوكي يحتاج أي خاصية.

### طريقة الاستخدام

- تدقيق الكوكيز المُرسلة في أول طلب:

```bash
cookiecheck https://example.com
```

### ملاحظات وحدود

يرى فقط الكوكيز المُرسلة في هذا الطلب الواحد (وليس بعد تسجيل الدخول). على http العادي يُتخطى فحص Secure. استخدمها فقط على أنظمة تملكها أو لديك إذن كتابي صريح باختبارها.

### تنبيه قانوني

استخدمها فقط على أنظمة تملكها أو لديك إذن كتابي صريح باختبارها.

</div>
