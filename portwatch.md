# `portwatch` - Listening-Port Watcher | مراقب المنافذ المفتوحة

**Category / الفئة:** Network & Web | الشبكات والويب  
**Quick help / مساعدة سريعة:** `sectools info portwatch` · `sectools info portwatch --lang ar` · `portwatch --help`

---

## English

### What it does

Lists the TCP ports your own machine is listening on (marking which are exposed beyond localhost), saves a baseline and alerts when a new port appears.

### Why it matters

A new unexpected listening port can mean a backdoor, a forgotten dev server or malware. Detect it early.

### Usage

- show listening ports now:

```bash
portwatch list
```

- save the baseline:

```bash
portwatch snapshot -o ports.json
```

- compare with the baseline (exit 1 if new ports):

```bash
portwatch diff ports.json
```

### Notes and limits

Reads /proc/net/tcp: works on Linux and usually Termux; not on Windows/macOS. Local only: it never scans other hosts.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يعرض منافذ TCP التي يستمع عليها جهازك (ويبيّن أيها مكشوف خارج localhost) ويحفظ خط أساس وينبّه عند ظهور منفذ جديد.

### الفائدة

ظهور منفذ مفتوح غير متوقع قد يعني باب خلفي أو سيرفر تطوير منسي أو برمجية خبيثة. اكتشفه مبكراً.

### طريقة الاستخدام

- عرض المنافذ المفتوحة الآن:

```bash
portwatch list
```

- حفظ خط الأساس:

```bash
portwatch snapshot -o ports.json
```

- المقارنة مع خط الأساس (كود 1 عند وجود منفذ جديد):

```bash
portwatch diff ports.json
```

### ملاحظات وحدود

يقرأ /proc/net/tcp: يعمل على Linux وغالباً Termux، ولا يعمل على Windows/macOS. محلي فقط ولا يفحص أجهزة أخرى.

</div>
