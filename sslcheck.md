# `sslcheck` - TLS / Certificate Checker | فاحص شهادة SSL/TLS

**Category / الفئة:** Network & Web | الشبكات والويب  
**Quick help / مساعدة سريعة:** `sectools info sslcheck` · `sectools info sslcheck --lang ar` · `sslcheck --help`

---

## English

### What it does

Connects to a server and reports the certificate (subject, issuer, expiry, days left), the negotiated protocol and cipher, and flags expired, self-signed, untrusted certificates and obsolete TLS 1.0/1.1.

### Why it matters

An expired certificate takes your site down and weak TLS exposes users. Run it in cron to be warned before expiry.

### Usage

- check a site on port 443:

```bash
sslcheck example.com
```

- custom port:

```bash
sslcheck myserver:8443
```

- trust your own CA:

```bash
sslcheck internal.local --cafile ca.pem
```

### Notes and limits

Whether old protocol versions can be probed depends on your Python/OpenSSL build; if the client cannot test them, they are silently skipped. Use it only on systems you own or have explicit written permission to test.

### Legal notice

Use it only on systems you own or have explicit written permission to test.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يتصل بالسيرفر ويعرض الشهادة (الجهة والمُصدر وتاريخ الانتهاء والأيام المتبقية) والبروتوكول والتشفير المستخدم، وينبّه على الشهادات المنتهية أو الذاتية أو غير الموثوقة وعلى TLS 1.0/1.1 القديمة.

### الفائدة

الشهادة المنتهية توقف موقعك وضعف TLS يعرّض المستخدمين للخطر. شغّلها دورياً لتُنبَّه قبل الانتهاء.

### طريقة الاستخدام

- فحص موقع على المنفذ 443:

```bash
sslcheck example.com
```

- منفذ مخصص:

```bash
sslcheck myserver:8443
```

- الوثوق بجهة إصدار خاصة بك:

```bash
sslcheck internal.local --cafile ca.pem
```

### ملاحظات وحدود

إمكانية اختبار إصدارات البروتوكول القديمة تعتمد على نسخة Python/OpenSSL عندك، وإن تعذّر الاختبار يتم تخطيه بصمت. استخدمها فقط على أنظمة تملكها أو لديك إذن كتابي صريح باختبارها.

### تنبيه قانوني

استخدمها فقط على أنظمة تملكها أو لديك إذن كتابي صريح باختبارها.

</div>
