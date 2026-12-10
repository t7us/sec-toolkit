# `cipher` - Classic Ciphers (CTF) | الشيفرات الكلاسيكية (CTF)

**Category / الفئة:** Learning & Reporting | التعلّم والتقارير  
**Quick help / مساعدة سريعة:** `sectools info cipher` · `sectools info cipher --lang ar` · `cipher --help`

---

## English

### What it does

Caesar/ROT with automatic brute force, Atbash, Vigenere encrypt/decrypt and single-byte XOR brute force of hex data.

### Why it matters

Great for learning how classic cryptography works and for solving CTF challenges quickly.

### Usage

- decrypt with a known shift:

```bash
cipher caesar 'Khoor' -k 3 -d
```

- brute-force every shift:

```bash
cipher caesar 'Khoor Zruog'
```

- Vigenere decrypt:

```bash
cipher vigenere 'LXFOPV' --key LEMON -d
```

- single-byte XOR brute force:

```bash
cipher xor 1f0c0a0b
```

### Notes and limits

These ciphers are trivially breakable and are for learning only. Never use them to protect real data (use `filecrypt`). Scoring assumes English text.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

شيفرة قيصر/ROT مع كسر تلقائي بالتجربة وAtbash وتشفير/فك Vigenere وكسر XOR أحادي البايت لبيانات hex.

### الفائدة

ممتازة لتعلّم كيف تعمل الشيفرات الكلاسيكية ولحل تحديات CTF بسرعة.

### طريقة الاستخدام

- فك بإزاحة معروفة:

```bash
cipher caesar 'Khoor' -k 3 -d
```

- تجربة كل الإزاحات:

```bash
cipher caesar 'Khoor Zruog'
```

- فك Vigenere:

```bash
cipher vigenere 'LXFOPV' --key LEMON -d
```

- كسر XOR أحادي البايت:

```bash
cipher xor 1f0c0a0b
```

### ملاحظات وحدود

هذه الشيفرات سهلة الكسر وللتعلّم فقط. لا تستخدمها لحماية بيانات حقيقية (استخدم `filecrypt`). التقييم التلقائي يفترض نصاً إنجليزياً.

</div>
