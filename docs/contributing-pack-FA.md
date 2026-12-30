# روش مشارکت و افزودن Review Pack بدون تغییر هسته

Security Guardian از پک‌های بررسی توصیفی (`*.pack.json`) با اعتبارسنجی سخت‌گیرانه (fail-closed) در `security_packs.py` پشتیبانی می‌کند؛ بنابراین مشارکت‌کنندگان می‌توانند شاخص‌های محدود یک فریم‌ورک و تست‌های آن را بدون ویرایش `security_scan.py` یا `security_project.py` اضافه کنند.

## ۱. کپی کردن فایل الگو

فایل `plugins/security-guardian/skills/security-guardian/references/packs/_template.pack.json` را در همان پوشه با نام `<pack-id>.pack.json` کپی کنید (فایل‌هایی که با `_` شروع می‌شوند به عنوان الگو نادیده گرفته می‌شوند).

## ۲. تکمیل فیلدهای الزامی

- `schema_version`: باید `1` باشد.
- `pack_id`: حروف کوچک و خط تیره (`^[a-z][a-z0-9-]{1,48}$`)، یکتا، و بدون تداخل با پک‌های داخلی (`web-core`، `backend-core`، `react-next`، `vue-nuxt`، `svelte-kit`، `express-fastify` و غیره).
- `pack_version`: عدد صحیح مثبت (`1`، `2` و ...).
- `display_name`: عنوان کوتاه و خوانا برای پک.
- `roles`: زیرمجموعه غیرخالی از `["frontend", "backend", "mobile"]` جهت حفظ جداسازی دامنه (scope isolation).
- `frameworks` و/یا `package_dependencies`: حداقل یک انتخاب‌گر مطابق نام فریم‌ورک کشف‌شده یا نام وابستگی داخل `package.json`.
- `file_suffixes`: فهرست غیرخالی از پسوند فایل‌ها (مثلاً `[".astro", ".ts"]`).
- `rules`: فهرست غیرخالی قوانین، هر کدام شامل:
  - `rule_id`: شناسه حروف بزرگ با نقطه (`FRAMEWORK.DOMAIN.RULE_NAME`).
  - `legacy_control_id`: یک شناسه کنترل معتبر موجود در `references/controls.json`.
  - `label`: برچسب کوتاه و بدون افشای متن خام یا اسرار.
  - `pattern`: عبارت باقاعده محدود پایتون (حداکثر `500` کاراکتر).
  - `confidence`: یکی از مقادیر `low`، `medium` یا `high`.
  - `severity`: یکی از مقادیر `low`، `medium`، `high` یا `critical`.
  - فیلد اختیاری `file_suffixes`: زیرمجموعه‌ای از `file_suffixes` پک.
- `limitations`: فهرست غیرخالی محدودیت‌ها که صریحاً بیان کند شاخص‌های هیوریستیک به‌معنای اثبات آسیب‌پذیری یا گواهی امنیت نیستند.

## ۳. افزودن تست‌های ایزوله

مطابق الگوی `plugins/security-guardian/skills/security-guardian/tests/test_contributor_pack_template.py` موارد زیر را تست کنید:

۱. نمونه‌های مثبت خروجی `status: "HEURISTIC_REVIEW_ONLY"` همراه با `pack_id`، `pack_version` و `rule_id` تولید کنند.
۲. نمونه‌های امن (منفی) صفر تطابق بدهند و هرگز `verification: "VERIFIED_PASS"` ثبت نکنند.
۳. توکن‌های خصوصی تست (canary) هرگز در خروجی JSON یا Markdown بازتاب نشوند.
۴. جداسازی دامنه برقرار باشد: پک `frontend` در `--profile backend`، ریشه‌های انتخاب‌نشده `--component` یا اسکن legacy بدون پروفایل اجرا نشود.

## ۴. اعتبارسنجی محلی

```bash
python3 -m unittest discover -s plugins/security-guardian/skills/security-guardian/tests -p "test_contributor_pack_template.py" -v
python3 scripts/validate_package.py
```
