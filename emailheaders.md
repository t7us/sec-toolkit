# `emailheaders` - Email Header Analyzer | محلل ترويسات البريد

**Category / الفئة:** Logs, Forensics & Threat Intel | السجلات والتحليل الجنائي واستخبارات التهديد  
**Quick help / مساعدة سريعة:** `sectools info emailheaders` · `sectools info emailheaders --lang ar` · `emailheaders --help`

---

## English

### What it does

Analyses raw email headers: SPF/DKIM/DMARC results, From vs Return-Path/Reply-To/Message-ID mismatches, display-name tricks and the relay chain with origin IPs. Gives a risk score.

### Why it matters

Helps you decide if a suspicious email is a phishing/spoofing attempt, and gives evidence for a report.

### Usage

- analyse a saved email (.eml) or headers:

```bash
emailheaders message.eml
```

- from stdin:

```bash
cat headers.txt | emailheaders
```

### Notes and limits

Get the full headers via 'Show original' / 'View source' in your mail client. A high score is a strong hint, not a verdict; legitimate bulk senders can also mismatch.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يحلل ترويسات البريد الخام: نتائج SPF/DKIM/DMARC وعدم تطابق From مع Return-Path وReply-To وMessage-ID وحيل اسم العرض وسلسلة المرور مع عناوين المصدر. ويعطي درجة خطورة.

### الفائدة

يساعدك على الحكم إن كانت رسالة مشبوهة تصيّداً أو انتحالاً ويعطيك أدلة للتبليغ.

### طريقة الاستخدام

- تحليل رسالة محفوظة (.eml) أو ترويسات:

```bash
emailheaders message.eml
```

- من الإدخال القياسي:

```bash
cat headers.txt | emailheaders
```

### ملاحظات وحدود

احصل على الترويسات الكاملة من خيار 'عرض الأصل' / 'عرض المصدر' في بريدك. الدرجة العالية مؤشر قوي وليست حكماً قاطعاً؛ بعض المرسلين الشرعيين قد تتباين عندهم الحقول.

</div>
