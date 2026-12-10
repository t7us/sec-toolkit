# `codec` - Encoder / Decoder | مرمّز ومفكّك الترميزات

**Category / الفئة:** Learning & Reporting | التعلّم والتقارير  
**Quick help / مساعدة سريعة:** `sectools info codec` · `sectools info codec --lang ar` · `codec --help`

---

## English

### What it does

Encodes and decodes Base64, Base64URL, Base32, hex, URL encoding, ROT13, binary and Morse, and auto-detects which decoder produces readable text.

### Why it matters

Constant companion for CTFs, payload analysis and reading logs and tokens.

### Usage

- encode:

```bash
codec enc base64 'hello'
```

- decode:

```bash
codec dec hex 68656c6c6f
```

- guess the encoding:

```bash
codec detect 'SGVsbG8gV29ybGQ='
```

### Notes and limits

Encoding is not encryption: anyone can reverse it. Text is handled as UTF-8.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يرمّز ويفك Base64 وBase64URL وBase32 وhex وترميز URL وROT13 والثنائي وMorse، ويكتشف تلقائياً أي مفكّك يعطي نصاً مقروءاً.

### الفائدة

رفيق دائم لمسابقات CTF وتحليل الحمولات وقراءة السجلات والتوكنات.

### طريقة الاستخدام

- ترميز:

```bash
codec enc base64 'hello'
```

- فك الترميز:

```bash
codec dec hex 68656c6c6f
```

- تخمين الترميز:

```bash
codec detect 'SGVsbG8gV29ybGQ='
```

### ملاحظات وحدود

الترميز ليس تشفيراً: يستطيع أي شخص عكسه. يُعامَل النص بترميز UTF-8.

</div>
