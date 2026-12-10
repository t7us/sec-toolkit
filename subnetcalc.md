# `subnetcalc` - Subnet Calculator & IP Classifier | حاسبة الشبكات الفرعية وتصنيف IP

**Category / الفئة:** Network & Web | الشبكات والويب  
**Quick help / مساعدة سريعة:** `sectools info subnetcalc` · `sectools info subnetcalc --lang ar` · `subnetcalc --help`

---

## English

### What it does

Calculates network, netmask, wildcard, broadcast and host range of a CIDR, splits networks, checks if an IP is inside a range and classifies addresses (private, loopback, global...). IPv4 and IPv6.

### Why it matters

Needed daily for firewall rules, network scoping of a penetration test and reading logs.

### Usage

- network details:

```bash
subnetcalc info 192.168.1.77/24
```

- split into /26 subnets:

```bash
subnetcalc split 10.0.0.0/24 26
```

- is the IP in the range? (exit code 0/1):

```bash
subnetcalc contains 10.0.0.0/8 10.5.5.5
```

- classify an address:

```bash
subnetcalc classify 8.8.8.8
```

### Notes and limits

Pure offline calculation; sends nothing over the network.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يحسب الشبكة والقناع والـ wildcard والبث ونطاق الأجهزة لأي CIDR، ويقسّم الشبكات، ويتحقق أن IP داخل نطاق، ويصنّف العناوين (خاص، loopback، عام...). يدعم IPv4 وIPv6.

### الفائدة

تحتاجها يومياً لقواعد الجدار الناري وتحديد نطاق اختبار الاختراق وقراءة السجلات.

### طريقة الاستخدام

- تفاصيل الشبكة:

```bash
subnetcalc info 192.168.1.77/24
```

- تقسيم إلى شبكات /26:

```bash
subnetcalc split 10.0.0.0/24 26
```

- هل الـ IP داخل النطاق؟ (كود 0/1):

```bash
subnetcalc contains 10.0.0.0/8 10.5.5.5
```

- تصنيف عنوان:

```bash
subnetcalc classify 8.8.8.8
```

### ملاحظات وحدود

حساب محلي بالكامل ولا يرسل شيئاً عبر الشبكة.

</div>
