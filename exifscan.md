# `exifscan` - Photo Metadata (EXIF) Scanner | فاحص بيانات الصور (EXIF)

**Category / الفئة:** Logs, Forensics & Threat Intel | السجلات والتحليل الجنائي واستخبارات التهديد  
**Quick help / مساعدة سريعة:** `sectools info exifscan` · `sectools info exifscan --lang ar` · `exifscan --help`

---

## English

### What it does

Reads JPEG metadata (camera, software, date, owner, and GPS location) and shows a map link when GPS is embedded. Can write a clean copy with the EXIF removed.

### Why it matters

A photo you post can reveal your home location. Check and clean images before publishing them. Also useful in investigations.

### Usage

- show metadata and location leaks (exit 1 if GPS):

```bash
exifscan scan photo.jpg
```

- write a copy without EXIF:

```bash
exifscan strip photo.jpg -o clean.jpg
```

### Notes and limits

JPEG only. Many social networks already strip EXIF, but do not rely on it. The original file is never modified.

---

<div dir="rtl" align="right">

## العربية

### ما هي الأداة

يقرأ بيانات صور JPEG الوصفية (الكاميرا والبرنامج والتاريخ والمالك وموقع GPS) ويعرض رابط خريطة عند وجود GPS. ويستطيع كتابة نسخة نظيفة بدون EXIF.

### الفائدة

صورة تنشرها قد تكشف موقع بيتك. افحص الصور ونظّفها قبل نشرها. مفيدة أيضاً في التحقيقات.

### طريقة الاستخدام

- عرض البيانات وتسريب الموقع (كود 1 عند وجود GPS):

```bash
exifscan scan photo.jpg
```

- كتابة نسخة بدون EXIF:

```bash
exifscan strip photo.jpg -o clean.jpg
```

### ملاحظات وحدود

JPEG فقط. كثير من الشبكات الاجتماعية تزيل EXIF لكن لا تعتمد على ذلك. لا يُعدَّل الملف الأصلي.

</div>
