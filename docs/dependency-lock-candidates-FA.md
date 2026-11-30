# نامزد Lock هش وابستگی‌ها (#159)

[English](dependency-lock-candidates.md)

Workflow فقط‌خواندنی نامزد، Wheelهای باینری دقیق Fixture لینوکس Python 3.12 را بدون اجرای بسته سورس یا حل وابستگی اضافی دریافت می‌کند. هویت Metadata فایل‌ها بررسی و SHA-256 و فایل Requirements نامزد تولید می‌شود؛ سپس محیط تازه آفلاین با `--require-hashes`، `pip check` و تست واقعی Fixture بررسی می‌شود. Pin مخزن خودکار تغییر نمی‌کند. پیش از ارتقا به Lock ثبت‌شده، هش نامزد باید مستقلاً با ناشر تطبیق و بازبینی شود. تطبیق در همان Run اعتماد مستقل یا بهبود Scorecard نیست. گروه‌های دیگر npm و pip باقی هستند. انتشار انجام نمی‌شود.

## ارتقا به Lock ثبت‌شده

Artifact شماره 15239106793 از Run 46085947291 دانلود و SHA-256 هر هفت Wheel با صفحه فایل‌های رسمی PyPI تطبیق داده شد: [blinker 1.9.0](https://pypi.org/project/blinker/1.9.0/), [click 8.2.1](https://pypi.org/project/click/8.2.1/), [Flask 3.1.3](https://pypi.org/project/Flask/3.1.3/), [itsdangerous 2.2.0](https://pypi.org/project/itsdangerous/2.2.0/), [Jinja2 3.1.6](https://pypi.org/project/Jinja2/3.1.6/), [MarkupSafe 3.0.3](https://pypi.org/project/MarkupSafe/3.0.3/), [Werkzeug 3.1.9](https://pypi.org/project/Werkzeug/3.1.9/). فایل `scripts/requirements-framework-fixture-linux-py312.lock` فقط برای Linux x86_64 و CPython 3.12 است. CI اصلی نصب را با `--require-hashes`، تست انطباق Pinها و همان Runtime Fixture انجام می‌دهد. این تطبیق هش رجیستری است، نه تأیید مستقل امضای ناشر. نتیجه CI جدید و Scorecard بعد از Merge باقی است؛ سایر گروه‌های npm و pip پوشش داده نشده‌اند.

## نامزد وابستگی ابزارهای استاندارد

۲۵ نسخه دقیق در فایل `scripts/requirements-standards-candidate.txt` مجموعه نصب‌شده مشاهده‌شده در [Standards #67](https://github.com/omidkh68/security-guardian/actions/runs/46138806851/job/140959957750) هستند، شامل cvss، jsonschema، sarif-tools و وابستگی‌های غیرمستقیم. Job جداگانه مختص CI روی Linux x86_64 و CPython 3.12 فایل Wheel باینری را بدون حل وابستگی دریافت، هویت و هش را ثبت، نامزد را آفلاین با کنترل هش نصب و pip check و تست واقعی SARIF/CVSS با Schema پین‌شده اجرا می‌کند. Artifact وضعیت REVIEW_REQUIRED دارد، نه Lock پذیرفته‌شده یا تأیید امضای ناشر. هش‌های نامزد باید با فایل‌های رسمی PyPI تطبیق داده و پیش از ارتقا بازبینی شوند. Workflow پذیرش استاندارد تا ارتقا بدون تغییر است؛ گروه‌های PDF، npm و سایر وابستگی‌ها جدا باقی هستند. CI تازه باقی است.

### تطبیق رجیستری پیش از ارتقا

نامزد استاندارد در صورت اختلاف SHA-256 فایل Lock با خط مبنای دانلودشده Run #4 (`b519758f80ff327b116a2deb19e77b8d33f64fce9f94bc1cc96a90ded87609cb`) رد می‌شود. پیش از نصب، JSON نسخه رسمی PyPI هر نامزد دریافت و هویت نسخه، نام دقیق Wheel، عدم Yank و SHA-256 تطبیق داده می‌شود. رسید جداگانه شواهد رجیستری نگهداری می‌شود. هش Wheelهای CVSS 3.6 و jsonschema 4.25.1 نیز با صفحات عمومی PyPI تطبیق داشت؛ صفحه sarif-tools 3.0.0 از مرورگر بازبینی در دسترس نبود. هر ۲۵ تطبیق باید در CI موفق باشد؛ اختلاف پذیرفته نمی‌شود. این تطبیق متادیتای رجیستری است، نه تأیید مستقل امضای ناشر یا ارتقای Lock. CI تازه باقی است.

### پیشنهاد فعال‌سازی Lock استانداردها

از اجرای #7 و Artifact 15266820856، هش ZIP و Lock و برابری فهرست ۲۵ Wheel با رسید رجیستری بررسی شد. فقط همان Lock با SHA-256 b519758f80ff327b116a2deb19e77b8d33f64fce9f94bc1cc96a90ded87609cb برای CI استانداردها روی Linux x86_64 CPython 3.12 پیشنهاد می‌شود؛ نصب فقط Wheel با --require-hashes و بدون حل وابستگی و سپس pip check. تست‌های SARIF/CVSS/SBOM حفظ شده‌اند. وابستگی Runtime، اعتبارسنجی مستقل امضای ناشر، پوشش سایر پلتفرم‌ها یا افزایش Scorecard ادعا نمی‌شود. CI و ادغام باقی است.

## کاندیدای Hash Lock تست‌های PDF و انتشار (#159)

در Jobهای موفق Python 3.10/3.12/3.13 از [اجرای 46253959297](https://github.com/omidkh68/security-guardian/actions/runs/46253959297)، reportlab 4.5.1، pypdf 6.21.4 و charset-normalizer 3.5.3 نصب شدند؛ Pillow 12.3.0 و typing_extensions 4.16.0 روی Python 3.10 و Pillow 13.0.0 روی 3.12/3.13. Matrix جدید فقط برای بازبینی، Wheelهای دقیق هر Interpreter روی Linux x86_64 را دریافت، نام فایل/نسخه/هش و وضعیت non-yanked را با JSON رسمی PyPI تطبیق، کاندیدا را آفلاین با Hash Check و pip check در venv تازه نصب و تست‌های موجود PDF را اجرا می‌کند. تطبیق Registry به معنی Promote نیست. نیازمندی عمومی و نصب CI/Release تا بازبینی Artifact واقعی و پذیرش Lock جداگانه بدون تغییر است. هدف رفع دو هشدار واقعی pip در Scorecard است؛ بهبود امتیاز، تأیید مستقل امضا یا Lock سایر پلتفرم‌ها ادعا نمی‌شود.

### پذیرش Lock بازبینی‌شده PDF (2026-11-29)

هر ۱۷ Check مربوط به #240 موفق شد. Artifactهای 15307173767 (Python 3.10)، 15307673764 (3.12) و 15307409703 (3.13) دانلود شدند و هش ZIP با GitHub، هش Manifest و Lock و هر ۱۳ ردیف Wheel در کاندیدا و رسید تطبیق PyPI مطابقت داشتند. تغییر پیشنهادی همان بایت‌های Lock را در CI Linux x86_64 و تست انتشار Python 3.12 به کار می‌گیرد و Lock قبلی استانداردها را برای اعتبارسنج SBOM انتشار در venv جدا استفاده می‌کند. نصب‌ها با PyPI صریح، فقط Wheel، بدون Resolve، require-hashes و pip check انجام می‌شوند. نیازمندی اختیاری عمومی بدون تغییر است. این بازبینی Artifact به نمایندگی نگهدارنده است، نه تأیید مستقل انسانی یا امضای ناشر. CI جدید لازم است؛ اجرای Tag انتشار همچنان مسدود به #105 است. Lock وابستگی‌های npm و Code Review مستقل باقی هستند؛ بهبود امتیاز Scorecard ادعا نمی‌شود.

## کاندیدای Lock ابزارهای npm در CI (#159)

چهار گروه جدا (TypeScript 5.9.3، Mermaid 11.17.2/Puppeteer Core 24.31.0 و Manifestهای موجود Angular SSR و Nest HTTP) Lock نسخه ۳ npm را فقط برای بازبینی و بدون Lifecycle Script ایجاد می‌کنند. هر ردیف غیرریشه باید نسخه دقیق، Tarball متعارف HTTPS رجیستری npm و Integrity SHA-512 داشته باشد؛ نسخه مستقیم و هویت ریشه تطبیق داده می‌شوند. npm ci --ignore-scripts نصب را بر اساس کاندیدا بررسی می‌کند و سپس تست‌های موجود Parser، نمودار و Fixture واقعی اجرا می‌شوند. شاهد فقط Manifest عمومی Fixture، Lock و Inventory هش است. پیش از Commit هر Lock یا جایگزینی نصب CI، Artifact واقعی بازبینی شود. وابستگی Production، Lock ابزار Native Agent، امضای ناشر، پذیرش نهایی یا بهبود امتیاز Scorecard ادعا نمی‌شود.

### پذیرش Lock ابزارهای npm — دسته اول (2026-11-29)

هر ۱۴ Check مربوط به #243 موفق شد. چهار ZIP کاندیدا (15308852598، 15308827649، 15308783784، 15308573107) دانلود و هش ZIP، Manifest و Lock و هر ۳۱۳ ردیف با Receipt تطبیق داده شدند. این دسته Lock دقیق Angular SSR (۸ ردیف) و TypeScript (۱ ردیف) را به کار می‌گیرد؛ سه نصب موجود CI با npm ci، Script غیرفعال، Registry صریح و تطبیق بایت انجام می‌شوند. هش Lockها تست می‌شود. Mermaid (۱۹۴ ردیف) و Nest HTTP (۱۱۰ ردیف، یک Lifecycle Script اعلام‌شده که در CI کاندیدا اجرا نشد) در سطح Receipt بررسی شده‌اند ولی انتقال دقیق Lock و بازبینی Advisory آنها باقی است. نسخه پکیج، وابستگی Production یا پلتفرم پشتیبانی‌شده تغییر نکرده است. Integrity رجیستری امضای ناشر یا حکم نبود آسیب‌پذیری نیست. CI تازه لازم است.

### بازبینی Advisory دو Lock باقی‌مانده (2026-11-29)

#244 پس از ۱۴ Check ادغام شد. در [اجرای فقط‌خواندنی 46263645373](https://github.com/omidkh68/security-guardian/actions/runs/46263645373) هش ZIP، Receipt، Lock و Git Blob هر دو کاندیدای اولیه مطابقت داشت. npm audit برای Mermaid/Puppeteer تعداد ۱۱ ردیف (۹ High و ۲ Low) و برای Nest HTTP تعداد ۶ ردیف (۴ High و ۲ Moderate) گزارش کرد. این اعداد شامل روابط وابستگی غیرمستقیم‌اند، نه شمار ضعف یکتا. Lock قدیمی پذیرفته نمی‌شود. #245 نسخه‌های پیشنهادی رجیستری Mermaid 12.4.0، Puppeteer Core 25.19.0 و خانواده Nest 11.2.12 را با حفظ تست‌های Fixture/Browser و ثبت نسخه واقعی نصب‌شده آزمایش می‌کند. CI کاندیدا برای همه گروه‌ها Audit انجام می‌دهد و در صورت وجود Advisory یا پاسخ نامعتبر Fail می‌شود؛ گزارش حتی در Failure حفظ می‌شود. قبل از Merge، Lock جدید باید بازبینی و پذیرفته و Relay موقت حذف شود. وابستگی Production یا نسخه Runtime پشتیبانی‌شده تغییر نکرده و پاک بودن نسخه پیشنهادی پیش از تست ادعا نمی‌شود.

### پذیرش دو Lock باقی‌مانده npm (2026-11-29)

هر ۱۷ Check در bdd344b موفق شد. هش ZIP دو Artifact دانلودشده 15311648652 (Mermaid/Puppeteer) و 15311368700 (Nest HTTP) با GitHub، هش Manifest/Lock/Audit و هر ۲۳۸ ردیف با Receipt خام و Git Blob هر دو با بایت دقیق Lock اصلی تطبیق داشتند. هیچ Lifecycle Script اعلام نشده است. در اجرای 46265785264 هر چهار گروه صفر ردیف Advisory داشتند و اعتبارسنجی مرورگر Mermaid برای ۱۳۴/۱۳۴ نمودار موفق بود. Lock دقیق در مسیرهای CI موجود با npm ci، Script غیرفعال، Registry صریح و تطبیق بایت به کار گرفته می‌شود. Workflow شاهد اکنون بایت‌های Commitشده را به‌جای Resolve مجدد تست می‌کند و Fail در Advisory و گزارش خام را حفظ می‌کند. Relay موقت عمومی حذف شد. به‌روزرسانی بعدی نیازمند بازبینی Lock، به‌روزرسانی هش مورد انتظار و CI واقعی است. این شاهد محدود رجیستری است، نه امضای ناشر یا تضمین دائمی نبود آسیب‌پذیری. CI تازه و Merge لازم است؛ وابستگی CLIهای بیرونی و سازگاری Python 3.10/Pillow باقی‌اند.

### کاندیدای شواهد مهاجرت Python 3.11 (#159)

ماتریس کاندیدای Wheel مربوط به PDF، نسخه Python 3.11 را با Manifest موجود Pillow 13.0.0 و ReportLab 4.5.1 نیز آزمایش می‌کند. هش همه Wheelها با PyPI تطبیق داده می‌شود، نصب آفلاین با هش دقیق و pip check انجام می‌شود. سه گروه تست PDF موجود، تمام unittestهای Core و اعتبارسنجی بسته در محیط پیشنهادی اجرا می‌شوند؛ نسخه واقعی Python و Pillow بررسی می‌شود. این فقط Job اضافی بازبینی است، نه پذیرش Lock جدید، تغییر حداقل نسخه یا رفع Lock فعلی Python 3.10. Jobها و نیازمندی‌های 3.10/3.12/3.13 بدون تغییر باقی می‌مانند. تغییر حداقل نسخه به تأیید مالک و بازبینی Artifact واقعی Lock جدید نیاز دارد. انتشار یا معیار پذیرش تغییر نکرده است.
