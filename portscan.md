# `portscan` - Port Scanner | فاحص المنافذ

**Category / الفئة:** Network & Web | الشبكات والويب  
**Quick help / مساعدة سريعة:** `sectools info portscan` · `sectools info portscan --lang ar` · `portscan --help`

---

## English

### What it does

A fast multi-threaded TCP connect scanner that reports open ports and the usual service name.

### Why it matters

Shows which services your server or device exposes, so you can close what you do not need.

### Usage

- scan ports 1-1024:

```bash
portscan 127.0.0.1
```

- specific ports and ranges:

```bash
portscan myserver -p 22,80,443,8000-8100
```

- JSON output:

```bash
portscan 192.168.1.10 --json
```

### Notes and limits

TCP connect scan only (no UDP, no stealth modes). Scanning systems you do not own may be illegal. Use it only on systems you own or have explicit written permission to test.

### Legal notice

Use it only on systems you own or have explicit written permission to test.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

فاحص منافذ TCP سريع متعدد المسارات يعرض المنافذ المفتوحة واسم الخدمة المعتاد.

### الفائدة

يُظهر أي خدمات يكشفها سيرفرك أو جهازك لتغلق ما لا تحتاجه.

### طريقة الاستخدام

- فحص المنافذ 1-1024:

```bash
portscan 127.0.0.1
```

- منافذ ونطاقات محددة:

```bash
portscan myserver -p 22,80,443,8000-8100
```

- إخراج JSON:

```bash
portscan 192.168.1.10 --json
```

### ملاحظات وحدود

فحص اتصال TCP فقط (بدون UDP أو أنماط التخفي). فحص أنظمة لا تملكها قد يكون مخالفاً للقانون. استخدمها فقط على أنظمة تملكها أو لديك إذن كتابي صريح باختبارها.

### تنبيه قانوني

استخدمها فقط على أنظمة تملكها أو لديك إذن كتابي صريح باختبارها.

</div>
