# `filecrypt` - File Encryption | تشفير الملفات

**Category / الفئة:** Passwords & Cryptography | كلمات المرور والتشفير  
**Quick help / مساعدة سريعة:** `sectools info filecrypt` · `sectools info filecrypt --lang ar` · `filecrypt --help`

---

## English

### What it does

Encrypts and decrypts files with a password using AES-256-GCM (authenticated encryption) and scrypt key derivation. Detects wrong passwords and any tampering.

### Why it matters

Protect backups, notes and keys before storing them in the cloud or sending them. Uses well-reviewed primitives, not home-made crypto.

### Usage

- creates notes.txt.enc (asks for password twice):

```bash
filecrypt enc notes.txt
```

- decrypt to notes.txt:

```bash
filecrypt dec notes.txt.enc
```

- non-interactive use:

```bash
FC_PW=... filecrypt enc a.zip --password-env FC_PW
```

### Notes and limits

Requires `pip install cryptography`. A lost password cannot be recovered. The original file is never deleted: remove it yourself. Whole file is loaded in memory, so avoid multi-GB files.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يشفّر ويفك تشفير الملفات بكلمة سر باستخدام AES-256-GCM (تشفير موثَّق) واشتقاق المفتاح بـ scrypt. ويكتشف كلمة السر الخاطئة وأي عبث بالملف.

### الفائدة

احمِ النسخ الاحتياطية والملاحظات والمفاتيح قبل رفعها للسحابة أو إرسالها. يستخدم خوارزميات مراجَعة ومعتمدة وليس تشفيراً مبتكراً.

### طريقة الاستخدام

- ينشئ notes.txt.enc (يطلب كلمة السر مرتين):

```bash
filecrypt enc notes.txt
```

- فك التشفير إلى notes.txt:

```bash
filecrypt dec notes.txt.enc
```

- استخدام غير تفاعلي:

```bash
FC_PW=... filecrypt enc a.zip --password-env FC_PW
```

### ملاحظات وحدود

يتطلب `pip install cryptography`. كلمة السر الضائعة لا يمكن استرجاعها. لا يحذف الملف الأصلي: احذفه بنفسك. يُحمَّل الملف كاملاً في الذاكرة فتجنب الملفات الضخمة بالجيجابايت.

</div>
