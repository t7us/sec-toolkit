# `jwttool` - JWT Decoder & Auditor | فاحص وفاك رموز JWT

**Category / الفئة:** Passwords & Cryptography | كلمات المرور والتشفير  
**Quick help / مساعدة سريعة:** `sectools info jwttool` · `sectools info jwttool --lang ar` · `jwttool --help`

---

## English

### What it does

Decodes JSON Web Tokens, shows human-readable dates, audits for alg=none, missing/long expiry and risky headers (jku, x5u, kid), verifies HMAC signatures and checks whether the secret is a common weak one.

### Why it matters

JWT mistakes lead to authentication bypass. Test your own API's tokens and learn the typical flaws.

### Usage

- show header, payload and dates:

```bash
jwttool decode <token>
```

- list weaknesses (exit 1 on critical/high):

```bash
jwttool audit <token>
```

- is the HMAC secret guessable?:

```bash
jwttool weak <token> -w words.txt
```

- verify the signature:

```bash
jwttool verify <token> --secret KEY
```

### Notes and limits

Decoding is not verifying: never trust a JWT's contents without checking the signature on the server. Weak-secret checking is for tokens you own or are authorised to test. Supports HS256/384/512 for signature checks.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يفك رموز JWT ويعرض التواريخ بشكل مقروء ويدقق alg=none وغياب الانتهاء أو طوله وهيدرز خطرة (jku وx5u وkid) ويتحقق من توقيع HMAC ويفحص هل السر من الأسرار الضعيفة الشائعة.

### الفائدة

أخطاء JWT تؤدي إلى تجاوز المصادقة. اختبر توكنات الـ API الخاص بك وتعلّم الأخطاء المعتادة.

### طريقة الاستخدام

- عرض الترويسة والمحتوى والتواريخ:

```bash
jwttool decode <token>
```

- سرد نقاط الضعف (كود 1 عند الحرجة/العالية):

```bash
jwttool audit <token>
```

- هل سر HMAC سهل التخمين؟:

```bash
jwttool weak <token> -w words.txt
```

- التحقق من التوقيع:

```bash
jwttool verify <token> --secret KEY
```

### ملاحظات وحدود

فك الترميز ليس تحققاً: لا تثق بمحتوى JWT دون فحص التوقيع في السيرفر. فحص السر الضعيف للتوكنات التي تملكها أو لديك إذن باختبارها. يدعم HS256/384/512 في فحص التوقيع.

</div>
