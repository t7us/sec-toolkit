# `passtool` - Password Generator & Strength Checker | مولّد كلمات السر ومقيّم قوتها

**Category / الفئة:** Passwords & Cryptography | كلمات المرور والتشفير  
**Quick help / مساعدة سريعة:** `sectools info passtool` · `sectools info passtool --lang ar` · `passtool --help`

---

## English

### What it does

Generates cryptographically secure random passwords and memorable passphrases, and estimates the strength of a password in bits of entropy with warnings for common passwords, repeats and sequences.

### Why it matters

Strong unique passwords are the cheapest security upgrade. Uses Python's `secrets` module, not the predictable `random`.

### Usage

- five 24-character passwords:

```bash
passtool gen -l 24 -n 5
```

- a 6-word passphrase:

```bash
passtool phrase -w 6
```

- rate a password:

```bash
passtool check 'MyPassword123'
```

### Notes and limits

The strength score is an estimate, not a guarantee. Avoid typing real passwords in shared terminals: shell history may store them. The built-in wordlist is small; for passphrases use more words.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يولّد كلمات سر عشوائية آمنة تشفيرياً وعبارات مرور سهلة الحفظ، ويقدّر قوة كلمة السر بوحدة البت مع تحذيرات من الكلمات الشائعة والتكرار والتسلسل.

### الفائدة

كلمات السر القوية الفريدة أرخص ترقية أمنية. يستخدم وحدة `secrets` وليس `random` القابلة للتوقع.

### طريقة الاستخدام

- خمس كلمات سر من 24 حرفاً:

```bash
passtool gen -l 24 -n 5
```

- عبارة مرور من 6 كلمات:

```bash
passtool phrase -w 6
```

- تقييم كلمة سر:

```bash
passtool check 'MyPassword123'
```

### ملاحظات وحدود

درجة القوة تقدير وليست ضماناً. تجنب كتابة كلمات سر حقيقية في طرفيات مشتركة لأن سجل الأوامر قد يحفظها. قائمة الكلمات المدمجة صغيرة، فزد عدد الكلمات في العبارات.

</div>
