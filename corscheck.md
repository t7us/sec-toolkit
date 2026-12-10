# `corscheck` - CORS Misconfiguration Tester | فاحص إعدادات CORS

**Category / الفئة:** Network & Web | الشبكات والويب  
**Quick help / مساعدة سريعة:** `sectools info corscheck` · `sectools info corscheck --lang ar` · `corscheck --help`

---

## English

### What it does

Sends requests with attacker-like Origin headers (an evil site, the null origin, look-alike origins) and reports if the server reflects them, especially together with credentials.

### Why it matters

A reflected origin with credentials lets any website read a logged-in user's data from your API. It is a classic high-impact finding.

### Usage

- test an endpoint:

```bash
corscheck https://api.example.com/me
```

- test your local API:

```bash
corscheck http://localhost:3000/api --json
```

### Notes and limits

Test an authenticated endpoint to see the real impact. Use it only on systems you own or have explicit written permission to test.

### Legal notice

Use it only on systems you own or have explicit written permission to test.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يرسل طلبات بهيدر Origin يشبه المهاجم (موقع خبيث وأصل null وأصول مشابهة) ويبيّن إن كان السيرفر ينعكس عليها، خصوصاً مع السماح بالاعتمادات.

### الفائدة

انعكاس الأصل مع السماح بالاعتمادات يتيح لأي موقع قراءة بيانات المستخدم المسجّل من الـ API. وهي ثغرة كلاسيكية عالية الأثر.

### طريقة الاستخدام

- اختبار نقطة نهاية:

```bash
corscheck https://api.example.com/me
```

- اختبار الـ API المحلي:

```bash
corscheck http://localhost:3000/api --json
```

### ملاحظات وحدود

اختبر نقطة نهاية تتطلب تسجيل دخول لترى الأثر الحقيقي. استخدمها فقط على أنظمة تملكها أو لديك إذن كتابي صريح باختبارها.

### تنبيه قانوني

استخدمها فقط على أنظمة تملكها أو لديك إذن كتابي صريح باختبارها.

</div>
