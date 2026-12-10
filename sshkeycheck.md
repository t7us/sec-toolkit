# `sshkeycheck` - SSH Public-Key Auditor | مدقق مفاتيح SSH العامة

**Category / الفئة:** Passwords & Cryptography | كلمات المرور والتشفير  
**Quick help / مساعدة سريعة:** `sectools info sshkeycheck` · `sectools info sshkeycheck --lang ar` · `sshkeycheck --help`

---

## English

### What it does

Audits authorized_keys or public key files: key type and size, fingerprints, deprecated DSA, weak RSA (<2048 bits), duplicates, missing comments and missing restrictions.

### Why it matters

Old or forgotten keys are persistent backdoors into your servers. Review who has access and how strong their keys are.

### Usage

- audit ~/.ssh/authorized_keys:

```bash
sshkeycheck
```

- audit one public key:

```bash
sshkeycheck id_rsa.pub
```

### Notes and limits

Only looks at public keys (never private keys). Key size is computed for RSA, DSA, ECDSA and Ed25519.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يدقق ملف authorized_keys أو ملفات المفاتيح العامة: نوع المفتاح وحجمه والبصمات وDSA المهجور وRSA الضعيف (<2048 بت) والتكرار وغياب التعليق والقيود.

### الفائدة

المفاتيح القديمة أو المنسية أبواب خلفية دائمة إلى سيرفراتك. راجع من يملك الوصول ومدى قوة مفاتيحهم.

### طريقة الاستخدام

- تدقيق ~/.ssh/authorized_keys:

```bash
sshkeycheck
```

- تدقيق مفتاح عام واحد:

```bash
sshkeycheck id_rsa.pub
```

### ملاحظات وحدود

يفحص المفاتيح العامة فقط (وليس الخاصة). يحسب حجم مفاتيح RSA وDSA وECDSA وEd25519.

</div>
