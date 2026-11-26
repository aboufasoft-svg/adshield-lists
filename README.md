# مصنع قوائم درع — AdShield Lists Pipeline

هذا المجلد يُرفع إلى مستودع عام مستقل على GitHub (مثلاً `adshield-lists`) لتوليد وتوزيع قوائم الإعلانات والمواقع المخلة تلقائياً يومياً عبر **Cloudflare Pages** (المصدر الأساسي) و**GitHub Pages** (المصدر الاحتياطي).

## الملفات
- `build_lists.py`: يسحب القوائم، ينقّيها، يطبق `protected_allowlist.txt`، يتحقق عبر بوابة الأمان (`Sanity Gate`)، ويولّد `ads.txt.gz` و`adult.txt.gz` و`adult_seed.bin` و`lists.json` و`version.json`.
- `protected_allowlist.txt`: النطاقات الحيوية المحمية من الحجب (مع حماية نطاقاتها الأبوية).
- `custom_ads.txt` / `custom_adult.txt`: نطاقات مخصصة تضيفها يدوياً.
- `.github/workflows/update-lists.yml`: مهمة GitHub Actions اليومية التي تنشر المخرجات إلى فرع `gh-pages`.

## خطوات التفعيل السريعة
1. أنشئ مستودعاً عاماً (`Public`) باسم `adshield-lists` وارفع محتويات مجلد `lists-pipeline/` إلى جذره.
2. شغّل الـ Workflow يدوياً أول مرة من تبويب **Actions** -> **Update AdShield Lists** -> **Run workflow** لإنشاء فرع `gh-pages`.
3. فعّل **GitHub Pages** من **Settings -> Pages** على فرع `gh-pages` (`/ (root)`).
4. اربط المستودع في **Cloudflare Pages** على فرع الإنتاج `gh-pages` (بدون Build command).
