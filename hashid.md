# `hashid` - Hash Identifier | محدد نوع التجزئة

**Category / الفئة:** Passwords & Cryptography | كلمات المرور والتشفير  
**Quick help / مساعدة سريعة:** `sectools info hashid` · `sectools info hashid --lang ar` · `hashid --help`

---

## English

### What it does

Identifies the likely type of a hash from its length, character set and prefix (MD5, SHA family, bcrypt, Argon2, crypt, phpass, MySQL...) and says whether it is suitable for storing passwords.

### Why it matters

Quickly understand what you found in a database dump or config, and spot weak password storage in an audit.

### Usage

- identify a hash:

```bash
hashid 5f4dcc3b5aa765d61d8327deb882cf99
```

- JSON output:

```bash
hashid '$2b$12$...' --json
```

### Notes and limits

Identification is a guess: many hash types share the same length (e.g. MD5 and NTLM are both 32 hex characters). It does not crack hashes.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يحدد نوع التجزئة المحتمل من طولها وأحرفها وبادئتها (MD5 وعائلة SHA وbcrypt وArgon2 وcrypt وphpass وMySQL...) ويقول إن كانت مناسبة لتخزين كلمات السر.

### الفائدة

افهم بسرعة ما وجدته في تسريب قاعدة بيانات أو ملف إعداد، واكتشف التخزين الضعيف لكلمات السر أثناء التدقيق.

### طريقة الاستخدام

- تحديد نوع تجزئة:

```bash
hashid 5f4dcc3b5aa765d61d8327deb882cf99
```

- إخراج JSON:

```bash
hashid '$2b$12$...' --json
```

### ملاحظات وحدود

التحديد تخمين: أنواع كثيرة تشترك في نفس الطول (مثل MD5 وNTLM كلاهما 32 خانة hex). الأداة لا تكسر التجزئات.

</div>
