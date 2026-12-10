# `dnscheck` - DNS & Email-Security Auditor | مدقق DNS وأمان البريد

**Category / الفئة:** Network & Web | الشبكات والويب  
**Quick help / مساعدة سريعة:** `sectools info dnscheck` · `sectools info dnscheck --lang ar` · `dnscheck --help`

---

## English

### What it does

Audits a domain's SPF, DKIM, DMARC, MX and CAA records through DNS-over-HTTPS and explains weak policies (+all, p=none, multiple SPF records, too many lookups).

### Why it matters

Without proper SPF/DKIM/DMARC anyone can send email pretending to be your domain. This tells you what to publish.

### Usage

- audit a domain:

```bash
dnscheck example.com
```

- check a custom DKIM selector:

```bash
dnscheck example.com --selector mail2026
```

### Notes and limits

Queries a public DoH resolver (Cloudflare by default, so it sees the domain name you ask about). DKIM selectors are secret, so only common ones are tried unless you pass `--selector`.

### Legal notice

Use it only on systems you own or have explicit written permission to test.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يدقق سجلات SPF وDKIM وDMARC وMX وCAA لنطاقك عبر DNS-over-HTTPS ويشرح السياسات الضعيفة (+all وp=none وتعدد سجلات SPF وكثرة الاستعلامات).

### الفائدة

بدون SPF/DKIM/DMARC صحيحة يستطيع أي شخص إرسال بريد منتحلاً نطاقك. الأداة تخبرك بما يجب نشره.

### طريقة الاستخدام

- تدقيق نطاق:

```bash
dnscheck example.com
```

- فحص DKIM بمحدد مخصص:

```bash
dnscheck example.com --selector mail2026
```

### ملاحظات وحدود

يستعلم عبر خادم DoH عام (Cloudflare افتراضياً، فيرى اسم النطاق الذي تسأل عنه). محددات DKIM غير معلنة، فتُجرَّب الشائعة فقط ما لم تمرر `--selector`.

### تنبيه قانوني

استخدمها فقط على أنظمة تملكها أو لديك إذن كتابي صريح باختبارها.

</div>
