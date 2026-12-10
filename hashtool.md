# `hashtool` - File Hash & Integrity Tool | أداة التجزئة وسلامة الملفات

**Category / الفئة:** Passwords & Cryptography | كلمات المرور والتشفير  
**Quick help / مساعدة سريعة:** `sectools info hashtool` · `sectools info hashtool --lang ar` · `hashtool --help`

---

## English

### What it does

Computes file hashes (SHA-256 etc.), verifies a download against an expected checksum, and snapshots a folder to detect added, removed or modified files later.

### Why it matters

Proves a file was not corrupted or tampered with, and works as a lightweight file-integrity monitor for a server or website folder.

### Usage

- print the SHA-256:

```bash
hashtool hash release.zip
```

- check a download:

```bash
hashtool verify release.zip <sha256>
```

- save a baseline:

```bash
hashtool snapshot ./site -o manifest.json
```

- detect changes (exit 1 if any):

```bash
hashtool diff ./site manifest.json
```

### Notes and limits

Get the expected hash from a trusted channel, not from the same place as the file. The manifest itself should be stored somewhere an attacker cannot edit.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يحسب تجزئة الملفات (SHA-256 وغيرها) ويتحقق من تنزيل مقابل التجزئة المتوقعة، ويأخذ لقطة لمجلد لكشف الملفات المضافة أو المحذوفة أو المعدلة لاحقاً.

### الفائدة

يثبت أن الملف لم يتلف أو يُعبث به، ويعمل كمراقب خفيف لسلامة الملفات لمجلد سيرفر أو موقع.

### طريقة الاستخدام

- طباعة SHA-256:

```bash
hashtool hash release.zip
```

- التحقق من تنزيل:

```bash
hashtool verify release.zip <sha256>
```

- حفظ خط أساس:

```bash
hashtool snapshot ./site -o manifest.json
```

- كشف التغييرات (كود 1 عند وجودها):

```bash
hashtool diff ./site manifest.json
```

### ملاحظات وحدود

احصل على التجزئة المتوقعة من قناة موثوقة وليس من نفس مكان الملف. احفظ ملف manifest في مكان لا يستطيع المهاجم تعديله.

</div>
