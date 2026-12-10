# `weblog` - Web Attack Log Analyzer | محلل سجلات الويب للهجمات

**Category / الفئة:** Logs, Forensics & Threat Intel | السجلات والتحليل الجنائي واستخبارات التهديد  
**Quick help / مساعدة سريعة:** `sectools info weblog` · `sectools info weblog --lang ar` · `weblog --help`

---

## English

### What it does

Scans Nginx/Apache access logs (combined format) for SQL injection, XSS, path traversal, LFI/RFI, command injection, sensitive-file probing, admin-panel probing and scanner user-agents (sqlmap, nikto...). Groups results per IP.

### Why it matters

Shows who is attacking your website, with what technique, and whether the server answered 200 (possible success) or an error.

### Usage

- summary per attacker IP:

```bash
weblog /var/log/nginx/access.log
```

- list every suspicious request:

```bash
weblog access.log --details
```

- JSON output:

```bash
weblog access.log --json
```

### Notes and limits

Pattern-based: a matching request is suspicious, not proof of compromise. Look at the status code (200 on an attack request deserves investigation). Only the combined log format is parsed.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يفحص سجلات Nginx/Apache (التنسيق combined) بحثاً عن حقن SQL وXSS وتجاوز المسارات وLFI/RFI وحقن الأوامر ومحاولات الوصول لملفات حساسة ولوحات الإدارة وأدوات الفحص (sqlmap وnikto...). ويجمّع النتائج لكل IP.

### الفائدة

يبيّن من يهاجم موقعك وبأي أسلوب وهل ردّ السيرفر بـ200 (نجاح محتمل) أم بخطأ.

### طريقة الاستخدام

- ملخص لكل IP مهاجم:

```bash
weblog /var/log/nginx/access.log
```

- سرد كل طلب مشبوه:

```bash
weblog access.log --details
```

- إخراج JSON:

```bash
weblog access.log --json
```

### ملاحظات وحدود

يعتمد على الأنماط: الطلب المطابق مشبوه وليس دليل اختراق. انظر لرمز الحالة (200 على طلب هجومي يستحق التحقيق). يُحلَّل تنسيق combined فقط.

</div>
