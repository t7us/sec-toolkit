# `sshlog` - SSH Log Analyzer | محلل سجلات SSH

**Category / الفئة:** Logs, Forensics & Threat Intel | السجلات والتحليل الجنائي واستخبارات التهديد  
**Quick help / مساعدة سريعة:** `sectools info sshlog` · `sectools info sshlog --lang ar` · `sshlog --help`

---

## English

### What it does

Reads an SSH auth log (auth.log / secure), ranks the IPs and usernames behind failed logins and flags successful logins that came from an IP after many failures.

### Why it matters

Shows whether your server is under brute-force attack and, more importantly, whether one of the attempts succeeded.

### Usage

- analyse a log:

```bash
sshlog /var/log/auth.log
```

- flag IPs with 10+ failures:

```bash
sshlog auth.log --threshold 10 --json
```

### Notes and limits

Exit code 1 means a suspicious successful login was found. Defence tips: disable password login, use keys, use fail2ban. Reading /var/log/auth.log usually needs sudo.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يقرأ سجل مصادقة SSH (auth.log / secure) ويرتب عناوين IP وأسماء المستخدمين خلف محاولات الدخول الفاشلة وينبّه على تسجيل دخول ناجح جاء من IP بعد محاولات فاشلة كثيرة.

### الفائدة

يبيّن هل سيرفرك تحت هجوم تخمين كلمات سر، والأهم هل نجحت إحدى المحاولات.

### طريقة الاستخدام

- تحليل سجل:

```bash
sshlog /var/log/auth.log
```

- تنبيه على IP بـ10 فشل أو أكثر:

```bash
sshlog auth.log --threshold 10 --json
```

### ملاحظات وحدود

كود الخروج 1 يعني اكتشاف دخول ناجح مشبوه. نصائح الدفاع: عطّل الدخول بكلمة السر واستخدم المفاتيح وfail2ban. قراءة /var/log/auth.log تحتاج غالباً sudo.

</div>
