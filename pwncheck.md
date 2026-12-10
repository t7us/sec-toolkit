# `pwncheck` - Breached-Password Checker | فاحص كلمات السر المسرّبة

**Category / الفئة:** Passwords & Cryptography | كلمات المرور والتشفير  
**Quick help / مساعدة سريعة:** `sectools info pwncheck` · `sectools info pwncheck --lang ar` · `pwncheck --help`

---

## English

### What it does

Checks if a password appears in known data breaches using the Have I Been Pwned range API with k-anonymity: only the first 5 characters of the SHA-1 hash are sent.

### Why it matters

Reused or breached passwords are the main cause of account takeovers. Check before you use one.

### Usage

- prompts for the password (hidden input):

```bash
pwncheck
```

- read from stdin:

```bash
echo 'pw' | pwncheck --stdin
```

### Notes and limits

Needs internet. The password itself never leaves your machine. Passing it as an argument can leave it in shell history: prefer the prompt. Exit code 1 means found in breaches.

### Legal notice

Use it only on systems you own or have explicit written permission to test.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يفحص هل ظهرت كلمة سر في تسريبات بيانات معروفة عبر واجهة Have I Been Pwned بأسلوب k-anonymity: يُرسل فقط أول 5 أحرف من تجزئة SHA-1.

### الفائدة

كلمات السر المعاد استخدامها أو المسرّبة هي السبب الرئيسي لاختراق الحسابات. افحصها قبل استخدامها.

### طريقة الاستخدام

- يطلب كلمة السر (إدخال مخفي):

```bash
pwncheck
```

- قراءة من الإدخال القياسي:

```bash
echo 'pw' | pwncheck --stdin
```

### ملاحظات وحدود

يحتاج إنترنت. كلمة السر نفسها لا تغادر جهازك. تمريرها كوسيط قد يتركها في سجل الأوامر: فضّل الإدخال المخفي. كود الخروج 1 يعني أنها وُجدت في تسريبات.

### تنبيه قانوني

استخدمها فقط على أنظمة تملكها أو لديك إذن كتابي صريح باختبارها.

</div>
