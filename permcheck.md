# `permcheck` - Dangerous Permissions Finder | كاشف الصلاحيات الخطرة

**Category / الفئة:** Logs, Forensics & Threat Intel | السجلات والتحليل الجنائي واستخبارات التهديد  
**Quick help / مساعدة سريعة:** `sectools info permcheck` · `sectools info permcheck --lang ar` · `permcheck --help`

---

## English

### What it does

Finds world-writable files and directories (without sticky bit), sensitive files (.env, private keys, .htpasswd...) readable by others, wrong .ssh permissions and optionally SUID/SGID files.

### Why it matters

Wrong permissions let any local user or a compromised service read your secrets or modify your code: a classic privilege-escalation path.

### Usage

- scan a folder:

```bash
permcheck /var/www
```

- also list SUID/SGID files:

```bash
permcheck / --suid
```

### Notes and limits

Linux/macOS/Android permission model. Read-only: it reports but never changes permissions. Fix with `chmod 600 file` / `chmod 700 dir`.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يجد الملفات والمجلدات القابلة للكتابة من الجميع (بدون sticky bit) والملفات الحساسة (.env والمفاتيح الخاصة و.htpasswd...) المقروءة من الآخرين وصلاحيات .ssh الخاطئة، واختيارياً ملفات SUID/SGID.

### الفائدة

الصلاحيات الخاطئة تتيح لأي مستخدم محلي أو خدمة مخترقة قراءة أسرارك أو تعديل كودك: طريق كلاسيكي لرفع الصلاحيات.

### طريقة الاستخدام

- فحص مجلد:

```bash
permcheck /var/www
```

- وسرد ملفات SUID/SGID أيضاً:

```bash
permcheck / --suid
```

### ملاحظات وحدود

نموذج صلاحيات Linux/macOS/Android. للقراءة فقط: يبلّغ ولا يغيّر الصلاحيات. أصلح بـ `chmod 600 file` / `chmod 700 dir`.

</div>
