<div align="center" dir="rtl">

# 🛡️ Security Guardian

### امنیت متناسب با فناوری‌های پروژه، در دل ایجنت شما.

**باگ‌های امنیتی را پیدا کنید. ایمن اصلاح کنید. نتیجه را راستی‌آزمایی کنید. شواهد را نگه دارید.**

یک Skill امنیتی متن‌باز و آگاه از فناوری‌های پروژه؛ وضعیت فعلی پشتیبانی ایجنت‌ها در ادامه آمده است.

[![CI](https://github.com/omidkh68/security-guardian/actions/workflows/ci.yml/badge.svg)](https://github.com/omidkh68/security-guardian/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-MIT-blue)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)
[![npm](https://img.shields.io/npm/v/@omidkh68/security-guardian?color=cb3837&logo=npm)](https://www.npmjs.com/package/@omidkh68/security-guardian)
![Version](https://img.shields.io/badge/version-1.3.1-16a085)
![Offline Triage](https://img.shields.io/badge/scanner-offline%20%26%20read--only-brightgreen)

**۱۴۵ کنترل** · **۱۳ حوزه امنیتی** · **۱۰۷ Playbook** · **تاریخچه نسخه‌دار ممیزی**

[چرا Security Guardian؟](#why-security-guardian) · [شروع سریع](#quick-start) · [نحوه کار](#how-it-works) · [سناریوهای کاربردی](#real-world-use-cases) · [پیگیری یافته‌ها](#versioned-findings--audit-history) · [مستندات](#documentation) · [English](README.md)

</div>

> **وضعیت پشتیبانی ایجنت‌ها (۲۰۲۶-۱۲-۲۸):** پشتیبانی Gemini CLI در این پروژه بازنشسته شده است ([#278](https://github.com/omidkh68/security-guardian/issues/278)). گزینه‌های موجود کاندیدا و شواهد قدیمی مربوط به Gemini (`0.68.0`) صرفاً سابقه تاریخی هستند و به Antigravity منتقل نمی‌شوند. پذیرش بومی (Native) نسخه `v1.3.1` در Antigravity CLI (`agy 1.5.31`) روی `Python 3.13.16` زیر [#279](https://github.com/omidkh68/security-guardian/issues/279) با موفقیت انجام شده است (چرخه کامل `audit -> fix -> verify -> 9/9 exports` و آزمون Adversarial بدون بریدگی `SKILL.md`)؛ سایر موارد یکپارچه‌سازی CLI همچنان در `#279` پیگیری می‌شوند. هیچ مجوز انتشار یا تغییری در Release Gate ایجاد نشده است.


---

<a id="why-security-guardian"></a>

## چرا Security Guardian؟

**ایجنت شما می‌تواند یک باگ امنیتی پیدا کند؛ Security Guardian روش مهندسی‌شده‌ای برای کشف، اصلاح، راستی‌آزمایی و به‌خاطرسپردن باگ‌های امنیتی به آن می‌دهد.**

یک پرامپت موردی امنیتی می‌تواند مفید باشد، اما محدوده بررسی، عمق تحلیل، شواهد و پیگیری آن به نحوه درخواست و اجرای بررسی بستگی دارد. Security Guardian بدون جایگزین‌کردن ایجنت شما، یک فرایند تکرارپذیر و مبتنی بر استانداردهای امنیتی را به ایجنت اضافه می‌کند.

| بررسی امنیتی موردی | با Security Guardian |
|---|---|
| محدوده بررسی بر اساس پرامپت تعیین می‌شود | کنترل‌های مشخص، معیارهای پذیرش و گردش کار قابل تکرار |
| احتمال تغییر یا ازقلم‌افتادن بررسی‌ها وجود دارد | کنترل‌های مرتبط و Playbookهای تخصصی بررسی را هدایت می‌کنند |
| توصیه‌ها ممکن است کلی باشند | فناوری‌ها و قابلیت‌های پروژه، بررسی‌های مرتبط را تعیین می‌کنند |
| ممکن است یک الگوی مشکوک، آسیب‌پذیری اعلام شود | سیگنال‌های احتمالی از یافته‌های تأییدشده جدا می‌شوند |
| ممکن است وصله‌ای بدون تست رگرسیون امنیتی پیشنهاد شود | اصلاح حداقلی و مجاز با شواهد اعتبارسنجی مرتبط |
| نتیجه ممکن است فقط در متن گفتگو بماند | شناسه ثابت یافته، JSON/Markdown نسخه‌دار و گزارش PDF اختیاری |
| مشکلات حل‌نشده ممکن است فراموش شوند | ثبت وضعیت، علت مسدودبودن و اقدامات بعدی |
| دانش امنیتی باید در هر پرامپت تکرار شود | دانش امنیتی قابل استفاده مجدد در ایجنت فعلی شما |

ارزش این ابزار در این نیست که ایجنت عمومی چنین توانایی‌هایی ندارد؛ بلکه Security Guardian آن‌ها را **صریح، ساختاریافته و ماندگار** می‌کند.

### پنج ستون مهندسی

| ستون | تعهد محصول |
|---|---|
| **۰۱ · شناخت Stack** | شناخت پروژه و انتخاب بررسی‌های مرتبط با فناوری‌ها و محدوده واقعی آن |
| **۰۲ · کشف کاربردی آسیب‌پذیری‌ها** | اولویت‌دادن به ضعف‌های مهم، رایج و قابل‌اقدام؛ بررسی مسیرهای واقعی کد و مرزهای اعتماد |
| **۰۳ · اصلاح ایمن** | حفظ رفتار و معماری برنامه؛ الزام تأیید برای تغییرات حساس |
| **۰۴ · راستی‌آزمایی مبتنی بر شواهد** | تست ویژگی امنیتی موردنظر، تمایز میان اصلاحات تأییدشده و تأییدنشده و اعلام کمبود شواهد |
| **۰۵ · حافظه ماندگار امنیتی** | حفظ تاریخچه یافته‌ها، رگرسیون‌ها، ریسک‌های حل‌نشده و اقدامات بعدی در پروژه هدف |

**موجود در نسخه ۱.۳.۰:** نصب قابل‌حمل Skill، پایگاه دانش ۱۴۵ کنترل و ۱۰۷ Playbook، بررسی اولیه اکتشافی متناسب با محدوده، شش قانون اختیاری Semgrep، بازبینی و اصلاح با هدایت ایجنت، ثبت تست‌های مرتبط و گزارش‌های نسخه‌دار. **در دست توسعه:** بسته‌های فریم‌ورک‌های بیشتر، پروفایل‌های صریح محدوده بررسی برای توسعه‌دهندگان و موتور اجرایی قوی‌تر برای راستی‌آزمایی. [خط مبنای اندازه‌گیری‌شده](docs/wiki/SG-Baseline-v1.2.1-FA.md) · [چشم‌انداز و اصول توسعه](docs/wiki/SG-Vision-FA.md) · [نقشه راه](docs/wiki/SG-Roadmap-and-RFCs-FA.md).

> [!IMPORTANT]
> سیگنال اسکنر فقط یک **یافته احتمالی** است، نه اثبات آسیب‌پذیری؛ نبود سیگنال هم به‌معنی امن‌بودن نیست. نتایج به کد واقعی، شواهد در دسترس، تست‌های مجاز و ایجنت انتخاب‌شده بستگی دارند. Security Guardian ابزار صدور گواهی انطباق یا تست نفوذ خودکار مستقل نیست. ممیزی سورس برنامه را ویرایش نمی‌کند و اصلاحات به مجوز مناسب نیاز دارند.

## وضعیت انتشار — نسخه 1.3.0

نسخه 1.3.0 به‌صورت عمومی روی npm (`@omidkh68/security-guardian@1.3.0` با OIDC Trusted Publishing و امضای Provenance) و GitHub Releases (`v1.3.0`) منتشر شده است. پیگیری‌های پس از v1.3.0 در Issueهای #273، #275، #276، #277 و #279 باز هستند. جدول زیر خلاصه کارهای مهندسی ادغام‌شده و محدودیت شواهد آن‌هاست. برای مشاهده سورس دقیق نسخه منتشرشده به [تگ v1.3.0](https://github.com/omidkh68/security-guardian/tree/v1.3.0) مراجعه کنید:

| قابلیت | شواهد و محدودیت |
|---|---|
| محدوده و موجودی Pack | [حل‌کننده محدوده](docs/scope-resolution-FA.md)، [ماتریس پوشش نسخه ۲](docs/framework-coverage-FA.md): نشانه Manifest، نسخه دقیق نمونه مرجع، بدون تأیید پشتیبانی نسخه. |
| تشخیص | [توسعه معنایی](docs/semantic-expansion-FA.md)، [SQL برنامه واقعی](docs/real-app-sql-FA.md)، [قرارداد اختیاری Semgrep](docs/verification-matrix-FA.md): Candidate محدود و پوشش ناقص صریح. |
| اصلاح | [اجراکننده راستی‌آزمایی](docs/verification-runner-FA.md): اجرای محلی مجاز Python/Node و شواهد محدوده‌دار قبل/بعد؛ بدون تأیید خودکار یا مستقل اصلاح. |
| استاندارد و گزارش | [نگاشت](docs/standards-crosswalk-FA.md)، [PDF نسخه ۲ و شکاف پوشش](docs/pdf-reporting-FA.md): نگاشت مشورتی، نمای مدیریتی/فنی با حفظ حریم خصوصی. |
| بنچمارک | [بسته شواهد](docs/independent-benchmark-FA.md): معیارهای جداگانه رگرسیون مصنوعی و بازپخش خارجی شناخته‌شده؛ بدون نرخ دقت تجمیعی. |

یکپارچه‌سازی پروفایل ماندگار Agent (#32) در انتظار پذیرش کامل است؛ موارد باقی‌مانده پذیرش احرازشده Agent، بازبینی انسانی مستقل و پذیرش RFCهای باز تکمیل نشده‌اند. [وضعیت جاری RFCها](docs/wiki/SG-Roadmap-and-RFCs-FA.md) و [تاریخچه تغییرات](CHANGELOG-FA.md) را ببینید. انتشار نسخه به معنی پذیرش کامل این قابلیت‌ها نیست.

<a id="quick-start"></a>

## 🚀 شروع سریع

### روش پیشنهادی — نصب تعاملی چندایجنتی

اجرای سریع با npm/npx:

```bash
npx @omidkh68/security-guardian
```

یا نصب از سورس:

```bash
git clone https://github.com/omidkh68/security-guardian.git
cd security-guardian
bash install-agent.sh
```

رابط کاندیدای حفظ‌شده هنوز گزینه‌های قدیمی Gemini را نمایش می‌دهد. وجود این گزینه‌ها به معنی توصیه یا پشتیبانی فعلی نیست؛ تصاویر و نمونه‌های قدیمی را همراه وضعیت پشتیبانی بالا تفسیر کنید.

| ایجنت | نحوه فراخوانی در پروژه هدف |
|---|---|
| Claude Code | درخواست استفاده از Skill به نام security-guardian؛ فرمان Marketplace در ادامه آمده است. |
| Codex | `Use $security-guardian to audit this repository` |

برای نصب خودکار از `bash install-agent.sh --agent all --user` استفاده کنید یا [راهنمای نصب چندایجنتی](docs/multi-agent-FA.md) را ببینید. برای فعال‌کردن خروجی اختیاری و خودکار گزارش مدیریتی PDF، وابستگی‌های `requirements-pdf.txt` را در محیط Python مورد استفاده Tracker نصب کنید. [راهنمای گزارش PDF](docs/pdf-reporting-FA.md).

### گزینه A — نصب از Marketplace افزونه‌های Claude Code

در نشست ترمینال Claude Code اجرا کنید:

```text
/plugin marketplace add omidkh68/security-guardian
/plugin install security-guardian@security-guardian-marketplace
```

فرمان کامل Skill برای این افزونه:

```text
/security-guardian:security-guardian audit
```

فرمان کوتاه `/security-guardian` نیز ممکن است کار کند، به‌شرطی که فرمان یا Skill دیگری با همین نام تداخل نداشته باشد. شکل دارای فضای نام، بدون ابهام است. نصب Marketplace توسط Claude Code مدیریت می‌شود. [مستندات رسمی افزونه‌ها](https://code.claude.com/docs/en/plugin-marketplaces).

### گزینه B — نصب به‌صورت Skill مستقل

```bash
git clone https://github.com/omidkh68/security-guardian.git
cd security-guardian

# Available to Claude Code in every local project
bash install.sh --user

# OR available only inside one application repository
bash install.sh --project /path/to/your-app
```

از داخل برنامه‌ای که می‌خواهید بررسی کنید، در Claude Code فراخوانی کنید:

```text
/security-guardian audit
```

اگر نسخه قدیمی‌تری نصب کرده‌اید، از `bash install.sh --user --upgrade` یا `--project /path/to/your-app --upgrade` استفاده کنید. از نسخه قبلی Skill مستقل به‌طور خودکار پشتیبان نگه‌داری می‌شود. **از نصب هم‌زمان نسخه Plugin و Skill مستقل خودداری کنید** مگر اینکه تداخل احتمالی نام فرمان‌ها را بشناسید.

### گزینه C — اجرای اسکنر آفلاین بدون Claude Code

به **Python 3.11 یا جدیدتر** نیاز دارد و هیچ بسته شخص ثالث Python لازم نیست:

```bash
python3 plugins/security-guardian/skills/security-guardian/scripts/security_scan.py \
  --root /path/to/your-app --format markdown
```

برای دریافت JSON قابل‌پردازش توسط ابزارها:

```bash
python3 plugins/security-guardian/skills/security-guardian/scripts/security_scan.py \
  --root /path/to/your-app --format json --output /tmp/security-candidates.json
```

این اسکنر برای **بررسی اولیه و اولویت‌بندی (Triage)** است، نه تأیید مستقل هر ۱۴۵ کنترل. نمی‌تواند سرور زنده، مجوزهای Cloud IAM، سیاست‌های واقعی مربوط به اسرار در محیط تولید یا تنظیمات خارج از مخزن را بررسی کند.

## پیش‌نمایش محدوده بررسی (در دست توسعه — RFC #31)

شاخه توسعه فعلی، فهرست‌برداری خواندنی از Manifestها و پروفایل‌های صریح کامپوننت‌ها را اضافه می‌کند. این قابلیت برای شناخت پروژه است، **نه افزودن قواعد امنیتی اختصاصی فریم‌ورک‌های جدید**؛ نسخه منتشرشده ۱.۲.۱ هنوز این فرمان‌ها را ندارد.

```bash
python3 plugins/security-guardian/skills/security-guardian/scripts/security_scan.py \
  --root /path/to/project --discover --profile auto
```

از `--profile frontend|backend|fullstack|mobile|custom` استفاده کنید. برای انتخاب کامپوننت‌های مشخص، `--component <relative-root>` را تکرار کنید. [قرارداد تعیین محدوده](docs/scope-resolution-FA.md) را ببینید. اجرای مستقیم فرمان‌های قدیمی بدون Profile همچنان سازگار است.

## 🔍 اسکن ساختاری اختیاری و شواهد پوشش

Security Guardian علاوه بر بررسی اولیه Python بدون وابستگی خارجی، **امکان اختیاری تشخیص یافته‌های احتمالی بر اساس ساختار کد و AST با Semgrep محلی** را دارد. Semgrep بدون اطلاع نصب نمی‌شود و نبود این موتور به‌عنوان موفقیت گزارش نمی‌شود. قطعات خام کدی که با الگوها تطابق دارند از گزارش حذف می‌شوند.

اسکنر اصلی فایل‌های حذف‌شده از دامنه اسکن، محدودیت اندازه و عمق و ناقص‌ماندن احتمالی اسکن را گزارش می‌کند. برای هر اصلاح تأییدشده، اکنون باید یک تست موفق در همان Run به شناسه همان یافته متصل شود؛ سازگاری Git HEAD نیز در صورت امکان بررسی می‌شود. این سوابق گواهی مستقل اجرای واقعی تست‌ها نیستند.

جزئیات تست نصب در زمان اجرا، محدودیت‌های شواهد، آمادگی انتشار و تنظیمات GitHub در [ماتریس راستی‌آزمایی](docs/verification-matrix-FA.md) آمده است.

## 🧭 طبقه‌بندی کنترل‌ها و مهاجرت ایمن تاریخچه

برای یافته‌های امنیتی، بررسی اختیاری و قطعی نگاشت دسته‌بندی در نظر گرفته شده است. Tracker مغایرت آشکار دسته یافته و شناسه کنترل را رد می‌کند، یافته‌های مبهم یا ناشناخته را نیازمند بازبینی نگاشت علامت می‌زند و تغییر صریح و غیرمخرب طبقه‌بندی یافته‌های قدیمی را امکان‌پذیر می‌کند. تاریخچه Runها بدون اطلاع بازنویسی نمی‌شود؛ شناسه قدیمیِ جایگزین‌شده به شناسه جدید متصل می‌شود و از تعداد مشکلات فعال کنار می‌رود. این **کمک به طبقه‌بندی** است، نه تضمین معنایی خودکار برای همه ۱۴۵ کنترل.

برای بررسی Ledger قدیمی، `security_tracker.py mapping-audit --root .` را اجرا کنید و روش مهاجرت را در [مستندات پیگیری](docs/tracking-FA.md) بخوانید.

## 🎛️ فرمان‌ها

| فرمان در Claude Code | رفتار | آیا فایل برنامه تغییر می‌کند؟ |
|---|---|---|
| `/security-guardian audit` | شناسایی Stack، بازبینی کنترل‌های مرتبط، اولویت‌بندی ریسک‌ها و تولید یافته‌ها | کد برنامه تغییر نمی‌کند؛ **فایل‌های تاریخچه ممیزی نوشته می‌شوند** |
| `/security-guardian plan P0` | برنامه‌ریزی رفع مهم‌ترین ریسک‌ها، تست‌ها و بازگشت تغییرات | بدون تغییر کد؛ فقط تاریخچه |
| `/security-guardian fix ANG-01` | ایمن‌سازی هدفمند DOM/XSS در Angular بر مبنای محل‌های واقعی مصرف داده | ممکن است؛ با تأیید و بررسی‌های ایمنی |
| `/security-guardian fix API-01 BIZ-01` | بررسی DTO/Mass Assignment و مجوزدهی چندمستاجری | ممکن است؛ با تأیید و بررسی‌های ایمنی |
| `/security-guardian skill mobile-webview-bridge-audit` | بازکردن روش تخصصی پل Flutter WebView و کد Native | بدون تغییر زنده خودکار |
| `/security-guardian verify` | بازبینی یافته‌های شناخته‌شده و ثبت نتایج تست واقعی | لزوماً اصلاحی انجام نمی‌شود |
| `/security-guardian release-gate` | ارزیابی انتشار یا توقف انتشار (Go/No-Go) بر اساس شواهد | فقط تاریخچه |
| `/security-guardian roadmap` | تدوین برنامه مرحله‌ای اجرای اقدامات امنیتی | فقط تاریخچه |
| `/security-guardian control PKI-03` | توضیح کنترل، پیاده‌سازی و معیار پذیرش آن | فقط تاریخچه |

در نسخه Marketplace، به‌جای پیشوند `/security-guardian` از `/security-guardian:security-guardian` استفاده کنید.

> [!NOTE]
> حالت‌های عملیاتی ممیزی، از جمله `audit` و `plan`، یک Run جدید در `.security-guardian/` ثبت می‌کنند. عیب‌یابی فقط خواندنیِ نگاشت و خروجی مجدد PDF اجرای تازه ایجاد نمی‌کنند. `audit` فقط **نسبت به کد برنامه خواندنی است**، نه نسبت به کل فایل‌سیستم مخزن.

## 🧩 فناوری‌های تحت پوشش و قابلیت‌های فعلی (نسخه ۱.۳.۰)

| حوزه | نمونه پرسش‌های امنیتی |
|---|---|
| **Angular + SSR/PWA** | محل‌های XSS، دورزدن Sanitizer، Trusted Types، CSP، توکن‌های احراز هویت، قرارداد XSRF، نشت کش SSR، کش خصوصی Service Worker و Popupهای ناامن Mapbox/ECharts |
| **NestJS + REST/GraphQL/WS** | اعتبارسنجی DTO، Mass Assignment، مجوزدهی بر اساس نقش و منبع، CORS، اعتبارسنجی JWT، محدودیت نرخ، SSRF، Upload، امضای Webhook و پیچیدگی GraphQL |
| **Flutter + Android/iOS** | Keystore/Keychain، Callbackهای اعتماد TLS، پل WebView، اعتبارسنجی MethodChannel، Deep Link، نشست ذخیره‌شده، امضا و تنظیمات انتشار |
| **PKI و چرخه عمر گواهی** | اتصال CSR به کلید، کلید غیرقابل‌استخراج، رضایت کاربر برای تراکنش، بایت‌های استانداردشده داده امضاشده و قواعد وضعیت صدور/ابطال |
| **منطق کسب‌وکار و مستأجرها** | BOLA/IDOR، BOPLA، مرزهای RBAC/ABAC، هم‌زمانی، Replay در OTP، پرداخت، دعوت کاربران، انتقال مالکیت و مجوز دانلود |
| **داده و زیرساخت** | حداقل دسترسی PostgreSQL و RLS، جداسازی Redis، سخت‌سازی Linux، Nginx/TLS، تفکیک Docker، اسرار و پشتیبان‌گیری |
| **تحویل و عملیات** | Pipelineهای GitLab، Runner، ریسک وابستگی‌ها، SBOM، انتشار محافظت‌شده، پایش، پاسخ به رخداد و آمادگی باگ‌بانتی |

هر ۱۴۵ کنترل در [`references/controls.json`](plugins/security-guardian/skills/security-guardian/references/controls.json) و [فهرست خواندنی](plugins/security-guardian/skills/security-guardian/references/controls-index.md) هستند. وجود یک کنترل در کاتالوگ، اثبات بررسی یا رعایت آن نیست.

<a id="how-it-works"></a>

## 🧠 نحوه کار

```mermaid
flowchart TD
    A[اجرای Security Guardian در مخزن هدف] --> B[آغاز اجرای ممیزی نسخه‌دار]
    B --> C[کشف آفلاین Stack و بررسی اولیه الگوها]
    C --> D[انتخاب کنترل‌های مرتبط از کاتالوگ]
    D --> E[بررسی سورس و تنظیمات و Playbookهای تخصصی]
    E --> F{شواهد کافی است؟}
    F -- خیر --> G[NEEDS_REVIEW / OUT_OF_SCOPE / BLOCKED]
    F -- بله --> H[یافته تأییدشده یا کنترل راستی‌آزمایی‌شده]
    H --> I{اصلاح صریحاً درخواست شده؟}
    I -- خیر --> J[فهرست کارها و اقدامات بعدی]
    I -- بله --> K{تغییر پرریسک است؟}
    K -- بله --> L[دریافت تأیید جداگانه یا تعویق]
    K -- خیر --> M[وصله کوچک و برگشت‌پذیر]
    L --> M
    M --> N[اجرای تست‌های مجاز رگرسیون امنیتی]
    N --> O{تأیید با شواهد انجام شد؟}
    O -- بله --> P[VERIFIED_FIXED]
    O -- خیر --> Q[FIXED_UNVERIFIED]
    G --> R[نهایی‌سازی Snapshot اجرا]
    J --> R
    P --> R
    Q --> R
    R --> S[CURRENT.md + ledger.json + تاریخچه تغییرناپذیر Runها]
```

این گردش کار بین **یافته احتمالی / یافته تأییدشده / اصلاح‌شده اما تأییدنشده / اصلاح تأییدشده / ریسک پذیرفته‌شده / مسدودشده** تفاوت قائل می‌شود. ناپدیدشدن سیگنال اسکنر به‌تنهایی یافته قبلی را نمی‌بندد.

<a id="real-world-use-cases"></a>

## 📚 سناریوهای کاربردی دنیای واقعی

مثال‌های زیر **صرفاً آموزشی و فرضی** هستند، نه نتایج بررسی مخزن واقعی یک مشتری. روش‌های قدم‌به‌قدم در [docs/use-cases.md](docs/use-cases-FA.md) قرار دارند.

<details>
<summary><b>۱. آسیب‌پذیری XSS در Tooltipهای پویای نقشه Angular</b></summary>

**وضعیت:** داشبورد Angular برچسب سایتی را که کاربر می‌تواند کنترل کند به Popup نقشه شخص ثالث می‌فرستد؛ این Popup ورودی HTML می‌پذیرد. **بررسی:** کنترل‌های `ANG-01` و `ANG-13`، منشأ واقعی داده، محل مصرف در DOM و Escapeکردن خروجی. **اقدام:** نمایش امن به‌صورت متن و تست رگرسیون هدفمند. **پیگیری:** یافته احتمالی ← تأییدشده ← اصلاح ← در صورت اجرای واقعی تست، راستی‌آزمایی‌شده.

```text
/security-guardian audit
/security-guardian fix ANG-01
/security-guardian verify
```

</details>

<details>
<summary><b>۲. دسترسی غیرمجاز بین مستأجرها (IDOR) در NestJS</b></summary>

**وضعیت:** مسیر `GET /orders/:id` سفارش را فقط با شناسه آن پیدا می‌کند، در حالی که کاربر درخواست‌کننده به یک Tenant مشخص محدود است. **بررسی:** کنترل‌های `IAM-01`، `BIZ-01`، `DATA-02`، سیاست‌های Service و مرزهای Query در Repository. **اقدام:** مقیدکردن Query به Tenant استخراج‌شده از هویت معتبر و تست Tenant A در برابر Tenant B. UUID را معادل مجوز دسترسی ندانید.

```text
/security-guardian plan P0
/security-guardian fix BIZ-01
```

</details>

<details>
<summary><b>۳. دسترسی WebView در Flutter به عملیات امضای Native</b></summary>

**وضعیت:** یک پل JavaScript در WebView می‌تواند عملیات امضا درخواست کند. **بررسی:** فهرست مجاز Originها، مجوز متدها، رضایت کاربر، مالکیت کلید بومی و اعتبارسنجی واقعی سمت سرور (`MOB-05`، `MOB-08`، `PKI-04`). **اقدام:** پیشنهاد سخت‌سازی مرزهای اعتماد و دریافت تأیید قبل از تغییر رفتار امضا.

```text
/security-guardian skill mobile-webview-bridge-audit
/security-guardian plan P0
```

</details>

<details>
<summary><b>۴. درمعرض‌بودن Image داکر یا GitLab Runner</b></summary>

**وضعیت:** فایل Compose از `privileged: true` استفاده می‌کند یا سرویس‌های داخلی را در معرض دسترسی قرار می‌دهد؛ Pipelineهای انتشار نیز ممکن است اسرار را افشا کنند. **بررسی:** کنترل‌های `CLOUD-02`، `HOST-03`، کنترل‌های زنجیره تأمین مرتبط و تنظیمات مستقرشده. **اقدام:** تهیه وصله با حداقل دسترسی همراه با برنامه امن استقرار و بازگشت؛ **بدون مجوز، محیط تولید را تغییر ندهید**.

```text
/security-guardian audit
/security-guardian release-gate
```

</details>

<a id="versioned-findings--audit-history"></a>

## 🗂️ یافته‌ها و تاریخچه ممیزی نسخه‌دار

هر بار فراخوانی عملیاتی ممیزی، یک Run نسخه‌دار جدید را در **پروژه هدف** می‌سازد، نه در پوشه Skill نصب‌شده:

```text
my-angular-app/
└── .security-guardian/           # Keep private / ignored in Git
    ├── CURRENT.md               # Current unresolved/resolved status and reasons
    ├── index.json               # Run metadata and sequential version numbers
    ├── ledger.json              # Stable finding IDs and status history
    └── runs/
        ├── v0001-.../
        │   ├── RUN.md           # Human-readable report
        │   ├── manifest.json    # Git context, mode, test records, completion
        │   ├── scanner.json     # Unconfirmed offline signals
        │   ├── findings.json    # Snapshot of tracked findings
        │   └── events.jsonl     # Per-run event chronology
        └── v0002-.../
            └── ...
```

نمونه چرخه عمر یک یافته:

```text
v0001  SG-BIZ-01-xxxxxxxxxxxx  CANDIDATE
v0002  same finding ID         CONFIRMED_OPEN        (owner-scope bypass confirmed)
v0003  same finding ID         FIXED_UNVERIFIED     (patch applied; test unavailable)
v0004  same finding ID         VERIFIED_FIXED       (negative test executed, passed)
v0005  same finding ID         CONFIRMED_OPEN        (regression reproduced; reopened)
```

علت بازماندن یافته (مثل نبود Fixture برای تست Tenant، نداشتن دسترسی زیرساختی، مهاجرت پرخطر در محیط تولید یا پذیرش ریسک به‌وسیله تأییدکننده مشخص) باید مستند شود. **تست ثبت‌شده با `NOT_RUN` نمی‌تواند مبنای تأیید اصلاح باشد.** Tracker اجازه بازکردن دوباره Snapshot اجرای نهایی‌شده را نمی‌دهد.

پرس‌وجوی دستی از Tracker:

```bash
SG=~/.claude/skills/security-guardian/scripts/security_tracker.py
python3 "$SG" summary --root /path/to/app
python3 "$SG" history --root /path/to/app --id SG-BIZ-01-<actual-id>
```

[قراردادهای پیگیری](docs/tracking-FA.md) و [گردش کار داخلی پیگیری](plugins/security-guardian/skills/security-guardian/references/workflows/tracking.md) را ببینید.

## 🔐 ایمنی و مرزهای عملکرد

- **بدون ادعای کاذب پوشش کامل:** فقط بخشی از کنترل‌های کاتالوگ دارای نشانگرهای خودکار تحلیل ایستا هستند. برای هر کنترل، تصمیم مستقل درباره کاربرد آن و شواهد لازم است.
- **اسکنر اکتشافی آفلاین:** بدون نصب وابستگی، اسکن میزبان، درخواست HTTP خارجی یا تغییر سورس برنامه.
- **Tracker ابزار ثبت سوابق است، نه موتور اجرای تست امنیتی:** نتایج و شواهد از بازبینی واقعی و فرمان‌های اجراشده با مجوز می‌آیند؛ نباید آن‌ها را جعل کرد.
- **تأیید تغییرات پرریسک:** احراز هویت، RBAC، OTP، پرداخت، PKI، مهاجرت پایگاه داده، SSH/Firewall، اسرار CI و استقرار تولید صرفاً به‌خاطر یک درخواست کلی اصلاح، خودکار تغییر نمی‌کنند.
- **محرمانگی پیش‌فرض:** تاریخچه ممیزی ممکن است معماری داخلی یا آسیب‌پذیری‌های رفع‌نشده را آشکار کند. `.gitignore` این مخزن فقط همین مخزن را محافظت می‌کند؛ در صورت نیاز `.security-guardian/` را به `.gitignore` هر پروژه هدف اضافه کنید. اجرای جدید در پوشه خصوصی در صورت نبود فایل .gitignore آن را ایجاد می‌کند؛ قواعد موجود و شواهد از قبل ثبت‌شده تغییر نمی‌کنند. پیش از Stage وضعیت Git را بررسی کنید.
- نشانه محدود استثنا در فایل جاوااسکریپت مرتبط با دسترسی، الگوی مستقیم catch با return true را برای بررسی دستی مشخص می‌کند؛ تشخیص عمومی fail-open نیست. نامزدهای جدید خط نخست مشاهده‌شده را با حفظ شناسه پایدار ثبت می‌کنند.
- **توجه به مدل تهدید:** Guard سمت کلاینت، Obfuscation، WAF و خلاصه‌های AI جایگزین اجرای کنترل سمت سرور و تست تجربی نیستند.

[SECURITY.md](SECURITY.md)، [مدل امنیت و اعتماد](docs/security-model-FA.md) و [مراجع OWASP](docs/provenance-FA.md) را ببینید.

## 🧪 توسعه و تست

```bash
git clone https://github.com/omidkh68/security-guardian.git
cd security-guardian
python3 scripts/validate_package.py
python3 -m unittest discover -s plugins/security-guardian/skills/security-guardian/tests -v
# or
make validate test
```

GitHub Actions مجموعه تست آفلاین را روی سه نسخه Python اجرا می‌کند و کاتالوگ و تست اولیه نصب را بررسی می‌کند. CI **جایگزین بازبینی زمان اجرای مجاز برنامه هدف نیست**. اگر نسخه نصب‌شده Claude Code پشتیبانی کند، می‌توانید ساختار Marketplace را روی سیستم خود با `claude plugin validate .` اعتبارسنجی کنید.

## 📁 ساختار مخزن

```text
.
├── .claude-plugin/marketplace.json      # GitHub-installable marketplace
├── plugins/security-guardian/
│   ├── .claude-plugin/plugin.json       # Plugin metadata
│   └── skills/security-guardian/
│       ├── SKILL.md                     # Agent workflow
│       ├── scripts/                     # Offline scanner + versioned tracker
│       ├── references/
│       │   ├── controls.json            # 145 controls
│       │   ├── domains/                 # 13 domains
│       │   ├── playbooks/               # 107 playbooks
│       │   └── workflows/               # Audit/remediation/reporting rules
│       └── tests/
├── docs/                                # User/admin documentation
├── examples/                            # Sanitized demonstration scenarios
├── .github/                              # CI and community templates
├── install-agent.sh                     # Interactive/noninteractive multi-agent installer
├── install.sh                           # Standalone Claude Code Skill installer
└── LICENSE                              # MIT
```

<a id="documentation"></a>

## 📖 مستندات

| راهنما | محتوای راهنما |
|---|---|
| [نصب](docs/installation-FA.md) | تفاوت Plugin و Skill مستقل، محدوده کاربر/پروژه و ارتقا |
| [نصب‌کننده چندایجنتی](docs/multi-agent-FA.md) | راه‌اندازی تعاملی و فعال‌سازی |
| [گزارش‌های مدیریتی PDF](docs/pdf-reporting-FA.md) | گزارش‌های محلی اختیاری و محدودیت‌های اشتراک‌گذاری |
| [فرمان‌ها و حالت‌ها](docs/commands-FA.md) | معنای فرمان‌ها، مجوزها و مثال‌های دقیق |
| [معماری](docs/architecture-FA.md) | اسکنر، ایجنت، Playbookها، Tracker و مرزهای اعتماد |
| [سناریوهای کاربردی](docs/use-cases-FA.md) | هشت سناریوی واقع‌گرایانه امنیتی و نتیجه‌های مورد انتظار |
| [پیگیری](docs/tracking-FA.md) | معنای وضعیت‌ها، نسخه‌بندی، دلایل، اصلاح ناموفق و شناسه‌های رگرسیون |
| [مدل امنیتی](docs/security-model-FA.md) | اجرای امن، فایل‌های حساس و محدودیت‌ها |
| اثرانگشت راستی‌آزمایی ([EN](docs/verification-fingerprint.md)، [FA](docs/verification-fingerprint-FA.md)) | اتصال شواهد به فایل‌های انتخاب‌شده؛ نه اجرای مستقل تست |
| اجراکننده راستی‌آزمایی محلی ([EN](docs/verification-runner.md)، [FA](docs/verification-runner-FA.md)) | اجرای Python unittest و Node.js 22/24 node:test با مجوز صریح؛ رسید به معنی اصلاح تأییدشده نیست |
| [رفع اشکال](docs/troubleshooting-FA.md) | مشکلات رایج نصب یا پیگیری |
| [مشارکت در Playbookها](docs/contributing-playbook-FA.md) | افزودن یا بهبود امن کنترل‌ها |
| [منشأ و منابع](docs/provenance-FA.md) | استانداردها، خط مبنا و تفسیر امتیازهای دشواری |
| [فارسی](README-FA.md) | ترجمه کامل همین README به فارسی |

## 🤝 مشارکت

False Positive یافته‌اید؟ پشتیبانی از یک فریم‌ورک جدید می‌خواهید؟ می‌خواهید نگاشت OWASP را بهبود دهید یا تست رگرسیون اضافه کنید؟ [CONTRIBUTING.md](CONTRIBUTING.md) را بخوانید و سپس Issue یا Pull Request ارسال کنید. **آسیب‌پذیری پروژه‌های خصوصی را در Issue عمومی منتشر نکنید**؛ [SECURITY.md](SECURITY.md) را ببینید.

## 📜 مجوز و ارجاع به منابع

پیاده‌سازی اصلی Security Guardian، Playbookها و مستندات پروژه تحت [مجوز MIT](LICENSE) در دسترس هستند. کنترل‌های خط مبنا از راهنمای ارائه‌شده توسط کاربر به نام *Defense-in-Depth Software Security Engineering / 2026* گردآوری شده‌اند. ارجاع به OWASP، NIST، SLSA، Angular، NestJS، Flutter، Anthropic و محصولات شخص ثالث صرفاً اطلاع‌رسانی است؛ این سازمان‌ها **حامی مالی یا تأییدکننده پروژه نیستند**. استانداردهای شخص ثالثِ ارجاع‌شده، مجوزها و نشان‌های تجاری خود را حفظ می‌کنند.

**برای مهندسی امنیت دفاعی ساخته شده است: محلی ارزیابی کنید، با دقت اصلاح کنید، با شواهد راستی‌آزمایی کنید و هر تصمیم را ثبت کنید.**

## Skill قابل‌حمل چندایجنتی و گزارش PDF

پروژه یک فایل مرجع `SKILL.md` نگهداری می‌کند؛ ارجاع‌های تاریخی به ایجنت‌ها تابع وضعیت پشتیبانی بالاست. از Claude Marketplace یا `install-agent.sh` محلی برای نصب در مسیرهای `.agents/skills` استفاده کنید. [راهنمای چندایجنتی](docs/multi-agent-FA.md).

اجرای نهایی‌شده ممیزی در صورت نصب محلی ReportLab می‌تواند فایل‌های `RUN.pdf` و `CURRENT.pdf` را برای ارائه به ذی‌نفعان بسازد. این گزارش‌ها واقعیت‌های تأییدشده، کارهای انجام‌شده و ریسک‌ها را نشان می‌دهند، نه گواهی ساختگی امنیت یا انطباق. [راهنمای گزارش PDF](docs/pdf-reporting-FA.md).

برای عیب‌یابی مستقیم و فقط خواندنی نگاشت کنترل‌ها، `python3 <skill-dir>/scripts/security_tracker.py mapping-audit --root .` را اجرا کنید. برای خروجی مجدد PDF بدون ایجاد نسخه تازه ممیزی نیز `python3 <skill-dir>/scripts/security_report.py --root .` را اجرا کنید.

## چشم‌انداز مهندسی و نقشه راه

[سورس Wiki مهندسی](docs/wiki/SG-Home-FA.md) شامل وضعیت مبنای نسخه ۱.۲.۱، استانداردهای ۲۰۲۶ و طراحی آینده آگاه از محدوده پروژه است. RFCها پیشنهادهایی در انتظار بررسی‌اند، نه قابلیت‌های منتشرشده. [GitHub Wiki](https://github.com/omidkh68/security-guardian/wiki) جداگانه نگه‌داری می‌شود؛ [دستورالعمل انتشار Wiki](docs/wiki-publishing-FA.md) را ببینید.

فرمان [شواهد اجرای متصل به Tracker](docs/tracker-execution-evidence-FA.md) اجرای مستقیم محلی را از شواهد دستی تفکیک می‌کند. [English](docs/tracker-execution-evidence.md).

برای مشارکت‌کنندگان: [مستندات توزیع npm/npx](docs/npm-distribution-FA.md) ([English](docs/npm-distribution.md)) — به‌صورت عمومی با نام `@omidkh68/security-guardian@1.3.0` در رجیستری npm منتشر شده است.

[بسته نشانه‌های هسته وب](docs/web-core-FA.md) ([English](docs/web-core.md)): Candidateهای مشترک مرورگر در محدوده فریم‌ورک‌های کشف‌شده؛ نه تأیید اختصاصی فریم‌ورک.

[بسته نشانه‌های هسته بک‌اند](docs/backend-core-FA.md) ([English](docs/backend-core.md)): Candidateهای HTTP/API محدوده‌دار Node؛ نه اثبات مجوز یا تأیید اختصاصی فریم‌ورک.

[بسته بازبینی React/Next.js](docs/react-next-FA.md) ([English](docs/react-next.md)): نشانه‌های HTML خام، نام عمومی حساس‌نما و Source Map مرورگر در محدوده انتخاب‌شده؛ SSR و مجوز سرور نیازمند بازبینی هستند.

[بسته بازبینی Vue/Nuxt](docs/vue-nuxt-FA.md) ([English](docs/vue-nuxt.md)): نشانه‌های محدوده‌دار v-html و تنظیم عمومی؛ بازبینی دستی SSR و مجوز سرور.

[بسته بازبینی Svelte/SvelteKit](docs/svelte-kit-FA.md) ([English](docs/svelte-kit.md)): نشانه‌های محدوده‌دار HTML خام و Import محیطی عمومی؛ بازبینی دستی SSR و مجوز سرور.

[بسته بازبینی Express/Fastify](docs/express-fastify-FA.md) ([English](docs/express-fastify.md)): نشانه‌های محدوده‌دار اعتماد Proxy و پردازش خطای اعتبارسنجی؛ نیازمند بازبینی محیط و Handler.

[هدایت درخواست](docs/intent-routing-FA.md) ([English](docs/intent-routing.md)): انتخاب فریم‌ورک صریح با پیش‌نمایش فقط خواندنی پیش از ممیزی؛ ابهام نیازمند انتخاب است.

[بازبینی محدود SQL با AST پایتون](docs/python-sql-flow-FA.md) ([English](docs/python-sql-flow.md)): نشانه جریان ورودی تا Query در Flask/SQLite منتخب با مسیرهای محدود شرطی، Alias مستقیم و خلاصه تابع کمکی محلی؛ نه اثبات بهره‌برداری.

[تحلیل اختیاری AST جریان DOM در JS/TS](docs/js-dom-flow-FA.md) ([English](docs/js-dom-flow.md)): Parser خارجی با مجوز صریح؛ Candidate محدود جریان Location تا innerHTML، نه اثبات بهره‌برداری.

[بازبینی اختیاری جریان ورودی API تا SQL](docs/js-sql-flow-FA.md) ([English](docs/js-sql-flow.md)): تحلیل محدود Express/Fastify/NestJS تا متن Query در pg.

[بازبینی اختیاری SSR](docs/js-ssr-flow-FA.md) ([English](docs/js-ssr-flow.md)): تحلیل محدود Next.js Pages/App Router، رندر سرور و انتقال اعتبارنامه Angular، و Endpointهای HTML در Nuxt و SvelteKit؛ مسیرهای دیگر نیازمند بازبینی.

[بازبینی اختیاری شواهد مجوزدهی](docs/js-authz-flow-FA.md) ([English](docs/js-authz-flow.md)): ماتریس محدوده منابع Express، Fastify و NestJS با شرط‌های صریح Prisma و TypeORM؛ همه ردیف‌ها تأییدنشده.

[قرارداد معنایی AST](docs/semantic-contract-FA.md) ([English](docs/semantic-contract.md)): ماتریس منبع/مقصد و Binding، اعتبارسنجی مشترک Parser و شواهد Sanitizer.

نسخه ۲ تحلیل AST جریان DOM در JS/TS مسیرهای شرطی و خلاصه تابع کمکی همان فایل را اضافه می‌کند (#88).

نسخه ۴ تحلیل AST جریان SQL پایتون، مسیر عادی Context Manager مستقیم SQLite را اضافه می‌کند (#90) و معنای تراکنش/استثنا را ناقص گزارش می‌دهد.

[ماتریس پوشش فناوری و قرارداد توسعه Pack](docs/framework-coverage-FA.md) ([English](docs/framework-coverage.md)): موجودی نسخه‌دار Discovery، واجد شرایط بودن Heuristic/AST و وضعیت Runtime NOT_RUN؛ سیاست نگاشت و مهاجرت.

[ارزیابی مستقل تشخیص](docs/independent-benchmark-FA.md) ([English](docs/independent-benchmark.md)): مجموعه خارجی CWE-89، مجموعه مصنوعی جدا و مخرج شفاف معیارها.

[نگاشت استانداردها](docs/standards-crosswalk-FA.md) ([English](docs/standards-crosswalk.md)): روابط نسخه‌دار و تفکیک کاربرد و تأیید.

[گزارش‌دهی حرفه‌ای](docs/pdf-reporting-FA.md) ([English](docs/pdf-reporting.md)): گزارش مدیریتی و فنی PDF، JSON و Markdown، ریسک باقی‌مانده و خروجی نسخه نهایی.


توسعه #107: برای مدل‌های جاری و محدودیت‌ها و ارزیابی جداگانه، [توسعه پوشش معنایی](docs/semantic-expansion-FA.md) ([English](docs/semantic-expansion.md)) را ببینید. توضیحات نسخه‌های قبلی خط مبنای تاریخی هستند.

فهرست معماری قابلیت‌ها: [فارسی](docs/architecture-index-FA.md) · [English](docs/architecture-index.md).

[تحلیل SQL برنامه واقعی](docs/real-app-sql-FA.md) ([English](docs/real-app-sql.md)): AST پایتون نسخه ۱۳، Factory محدود Seed و Row، بستن گیرنده و منشأ Digest، مسیر محدود استثنا و Cleanup، شواهد محدود یک‌مرحله‌ای SQL بین ماژول‌ها، خلاصه محدود جایگزینی رشته (نه Sanitizer)، Parser آگاه از BOM و جریان محدود JSON، Factory محدود Cache در Context فلاسک و شرط ثابت روش HTTP، Factory با Import مطلق و مسیر نام‌دار، مسیر finally صریح و زنجیره execute/fetch؛ محدودیت ارزیابی خارجی صریح است.

ماتریس پوشش از نسخه مشترک Pack پایتون SQL با اسکنر استفاده می‌کند؛ Runner محلی مجاز Python/Node همچنان از راستی‌آزمایی کل فریم‌ورک جداست. [پوشش فریم‌ورک](docs/framework-coverage-FA.md) و [قرارداد معنایی](docs/semantic-contract-FA.md) را ببینید.

برای اصلاح محلی با تأیید صریح، `prepare-fix` و `review-fix` شواهد Git قبل/بعد در محدوده را نگه می‌دارند؛ این فرمان‌ها سورس برنامه را تغییر نمی‌دهند. [Verification Runner](docs/verification-runner-FA.md).

[پروفایل تأییدشده پروژه](docs/project-profile-FA.md) ([English](docs/project-profile.md)): پیش‌نمایش/اعمال صریح و استفاده مجدد از محدوده انتخاب‌شده؛ بارگذاری واقعی Agent هنوز تأیید نشده است.

اصلاح موانع RC5 سقف ۱۰۲۴ فایل برای حفظ فایل‌های نامرتبط را از سقف ثابت ۲۵۶ ورودی انتخابی جدا می‌کند، تمام کنترل‌های بایت و مسیر را حفظ می‌کند و توضیح محدودیت شواهد PDF را کنار خلاصه نگه می‌دارد؛ جدول محدوده ردیف‌به‌ردیف ادامه می‌یابد. [سقف‌های راستی‌آزمایی](docs/verification-runner-FA.md) و [صفحه‌بندی](docs/pdf-reporting-FA.md) را ببینید. ساخت کاندیدا و پذیرش تازه در انتظار بازبینی‌اند.
