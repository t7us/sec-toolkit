# `cvss` - CVSS v3.1 Calculator | حاسبة CVSS v3.1

**Category / الفئة:** Learning & Reporting | التعلّم والتقارير  
**Quick help / مساعدة سريعة:** `sectools info cvss` · `sectools info cvss --lang ar` · `cvss --help`

---

## English

### What it does

Calculates the CVSS v3.1 base score and severity (None/Low/Medium/High/Critical) from a vector string or from individual metrics.

### Why it matters

Standard way to rate a vulnerability in bug-bounty and penetration-test reports. Verified against the official reference scores.

### Usage

- -> 9.8 Critical:

```bash
cvss CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
```

- build from parts -> 6.1 Medium:

```bash
cvss --av n --ac l --pr n --ui r --s c --c l --i l --a n
```

### Notes and limits

Base score only (no temporal/environmental metrics). Choose metric values honestly: the score is only as good as your assessment.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يحسب درجة CVSS v3.1 الأساسية ومستوى الخطورة (None/Low/Medium/High/Critical) من سلسلة المتجه أو من المقاييس منفردة.

### الفائدة

الطريقة القياسية لتقييم الثغرة في تقارير Bug Bounty واختبار الاختراق. تم التحقق منه مقابل الدرجات المرجعية الرسمية.

### طريقة الاستخدام

- ← 9.8 حرجة:

```bash
cvss CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
```

- البناء من أجزاء ← 6.1 متوسطة:

```bash
cvss --av n --ac l --pr n --ui r --s c --c l --i l --a n
```

### ملاحظات وحدود

الدرجة الأساسية فقط (بدون المقاييس الزمنية/البيئية). اختر قيم المقاييس بأمانة: الدرجة بقدر دقة تقييمك.

</div>
