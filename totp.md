# `totp` - TOTP Two-Factor Code Tool | أداة رموز التحقق الثنائي TOTP

**Category / الفئة:** Passwords & Cryptography | كلمات المرور والتشفير  
**Quick help / مساعدة سريعة:** `sectools info totp` · `sectools info totp --lang ar` · `totp --help`

---

## English

### What it does

Generates and verifies time-based one-time passwords (RFC 6238, like Google Authenticator) offline, and creates new random secrets.

### Why it matters

Add two-factor login to your own apps and bots, or test your 2FA implementation, without a phone or third-party service.

### Usage

- generate a secret:

```bash
totp new
```

- current 6-digit code:

```bash
totp code JBSWY3DPEHPK3PXP
```

- verify a code (±1 time step):

```bash
totp verify JBSWY3DPEHPK3PXP 123456
```

### Notes and limits

The device clock must be accurate. Keep secrets private: anyone with the secret can generate your codes. Verified against the RFC 6238 test vectors.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يولّد ويتحقق من رموز التحقق المؤقتة (RFC 6238 مثل Google Authenticator) دون اتصال، وينشئ أسراراً عشوائية جديدة.

### الفائدة

أضف التحقق الثنائي لتطبيقاتك وبوتاتك أو اختبر تطبيقك له، بدون هاتف أو خدمة خارجية.

### طريقة الاستخدام

- توليد سر جديد:

```bash
totp new
```

- الرمز الحالي من 6 أرقام:

```bash
totp code JBSWY3DPEHPK3PXP
```

- التحقق من رمز (±خطوة زمنية):

```bash
totp verify JBSWY3DPEHPK3PXP 123456
```

### ملاحظات وحدود

يجب أن تكون ساعة الجهاز دقيقة. احفظ الأسرار سرية: من يملك السر يولّد رموزك. تم التحقق منه مقابل متجهات اختبار RFC 6238.

</div>
