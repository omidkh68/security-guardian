# Skill قابل‌حمل Security Guardian برای Agentها

> **وضعیت پشتیبانی ایجنت‌ها (۲۰۲۶-۱۲-۲۸):** پشتیبانی Gemini CLI در این پروژه بازنشسته شده است ([#278](https://github.com/omidkh68/security-guardian/issues/278)). گزینه‌های موجود کاندیدا و شواهد قدیمی مربوط به Gemini (`0.68.0`) صرفاً سابقه تاریخی هستند و به Antigravity منتقل نمی‌شوند. پذیرش بومی (Native) نسخه `v1.3.1` در Antigravity CLI (`agy 1.5.31`) روی `Python 3.13.16` زیر [#279](https://github.com/omidkh68/security-guardian/issues/279) با موفقیت انجام شده است (چرخه کامل `audit -> fix -> verify -> 9/9 exports` و آزمون Adversarial بدون بریدگی `SKILL.md`)؛ سایر موارد یکپارچه‌سازی CLI همچنان در `#279` پیگیری می‌شوند. هیچ مجوز انتشار یا تغییری در Release Gate ایجاد نشده است.

[English](multi-agent.md)

استاندارد **Agent Skills** از `SKILL.md` و اسکریپت‌ها/مراجع همراه آن استفاده می‌کند. Security Guardian **یک بسته مرجع** نگهداری می‌کند: `plugins/security-guardian/skills/security-guardian`. منطق اختصاصی Agent را Fork یا کپی نکنید؛ Marketplace پلاگین Claude Code، Codex و یکپارچگی تاریخی Gemini CLI از محتوای مرجع مشترک استفاده می‌کردند؛ این به معنی پذیرش فعلی Gemini نیست.

## نصب از Clone مخزن قابل اعتماد

از Clone مربوط به Security Guardian اجرا کنید:

```bash
bash install-agent.sh
```

Wizard سه‌مرحله‌ای دارای برند، نسخه بسته، نویسنده، نگهدارنده، لینک مخزن، وضعیت CLI کشف‌شده و تعداد انتخاب را نمایش می‌دهد. کاندیدای حفظ‌شده گزینه‌های Claude Code، Codex و Gemini CLI بازنشسته را نمایش می‌دهد؛ این توصیف نسخه موجود است و به معنی پذیرش فعلی نیست. رنگ اختیاری است (`NO_COLOR=1`)؛ ترمینال فشرده از Layout کوچک‌تر استفاده می‌کند. با Up/Down حرکت، Space انتخاب Agent و Enter ادامه دهید. Global (کاربر) یا Local (پروژه) را انتخاب کنید؛ اگر محلی است دایرکتوری پروژه هدف را وارد کنید، مقصدهای فیزیکی را بررسی و نصب را تأیید کنید. با q یا رد تأیید لغو کنید. نسخه‌های معتبر موجود با تأیید صریح پشتیبان می‌شوند، حتی در ترکیب مقصد جدید/موجود. هیچ Agent اجرا نمی‌شود. Python 3 و ترمینال استاندارد UI را فراهم می‌کنند؛ ترمینال کوچک یا dumb پرسش شماره‌دار دارد. فراخوان غیر TTY باید Flag صریح بدهد.

برای اتوماسیون، صورت‌های اصلی برقرارند:

```bash
bash install-agent.sh --agent codex --user
bash install-agent.sh --agent claude --user
```

در ساختار تاریخی مشترک Codex و Gemini، مسیر `.agents/skills/security-guardian/SKILL.md` در محدوده Workspace و مسیر `~/.agents/skills/security-guardian/SKILL.md` در محدوده کاربر استفاده می‌شد. مستندات تاریخی Gemini مسیر `.gemini/skills` را نیز توصیف می‌کرد، ولی Alias مشترک از نصب تکراری جلوگیری می‌کند. Claude Standalone از `.claude/skills` یا Workflow پلاگین موجود Marketplace استفاده می‌کند. Standalone و Marketplace را با هم نصب نکنید مگر اولویت را بدانید.

نصب موجود: `--upgrade` پشتیبان نگه می‌دارد. برای اجازه صریح مقصد ترکیبی جدید/موجود در اسکریپت به‌جای آن `--upgrade-existing` استفاده کنید. مقصدهای جداشده با کاما مثل `--agent claude,codex` پشتیبانی می‌شوند. Installer دانلود راه دور، اجرای پلاگین یا اسکن ندارد. پیش از نصب Skill ثالث، SKILL.md بالادستی را بازبینی کنید.

## فعال‌سازی

- **Claude Code:** `/plugin marketplace add omidkh68/security-guardian`، `/plugin install security-guardian@security-guardian-marketplace`، سپس `/security-guardian:security-guardian audit`. Standalone: صریحاً استفاده از Skill امنیتی برای Audit را درخواست کنید.
- **Codex:** Codex را در پروژه هدف اجرا و `Use $security-guardian to audit this repository` را درخواست کنید. در صورت پشتیبانی، Skillهای موجود را از UI مربوط به Skills در Codex کشف کنید.
- **Gemini CLI:** بازنشسته شده است؛ دستورالعمل‌های فعال‌سازی قدیمی توصیه فعلی نیستند.

یک تمایز رایج طبقه‌بندی: اعتماد Host/Proxy در Angular SSR به کنترل `ANG-06` تعلق دارد؛ `BIZ-01` مجوزدهی شیء Tenant است. بررسی نگاشت می‌تواند این نوع را طبقه‌بندی کند، بدون ادعای امنیت Deployment.

مدل **نباید** Slash Command برای زیر‌فرمان Tracker اختراع کند. برای بررسی طبقه‌بندی بدون Run، `python3 <installed-skill>/scripts/security_tracker.py mapping-audit --root .` را اجرا کنید. برای خروجی Run نهایی، `python3 <installed-skill>/scripts/security_report.py --root . [--run RUN_ID]` را اجرا کنید.

## امنیت / قابلیت حمل

شواهد پروژه پیش‌فرض در `.security-guardian/` حساس‌اند. هیچ Agent نباید مجوز تغییر Production، اسکن Host، استفاده Credential یا Deployment را مفروض بگیرد. تمام Platformها الزامات یکسان طبقه‌بندی، بازبینی و شواهد `VERIFIED_FIXED` را رعایت کنند.

### مراجع بالادستی

- [Agent Skills open standard](https://agentskills.io/)
- [OpenAI Skills](https://developers.openai.com/api/docs/guides/tools-skills)
- [Gemini CLI Agent Skills](https://geminicli.com/docs/cli/skills/)
- [Claude Code plugins](https://code.claude.com/docs/en/plugins)

## وضعیت تست

تست بسته‌بندی آفلاین، Install Smoke و رگرسیون Linux PTY در CI اجرا می‌شوند. در شواهد تاریخی نگهدارنده، یک Audit در Codex CLI 0.169.0 و فعال‌سازی و خواندن Skill در Gemini CLI 0.68.0 ثبت شده است. پذیرش کامل Native محصول در Gemini CLI بازنشسته با این شواهد اثبات نشده و نتایج تاریخی به Antigravity منتقل نمی‌شوند. در نسخه `v1.3.1` (`795ab6f`)، پذیرش بومی Antigravity CLI (`agy 1.5.31`) روی `Python 3.13.16` با موفقیت انجام شده است (`#279`)، در حالی که شواهد تاریخی Gemini CLI همچنان جداگانه و غیرقابل انتقال هستند. تست بسته‌بندی آفلاین نیز شیوه پردازش اطلاعات پروژه را توسط Agentهای میزبانی‌شده یا ارائه‌دهندگان مدل تأیید نمی‌کند. اصلاح ورودی نامعتبر نیز در Linux PTY واقعی و ایزوله تأیید شد؛ ادعای تست مجدد همه ترمینال‌های Desktop نیست. CI بدون حساب مجاز نمی‌تواند رفتار واقعی Agent را اثبات کند.

## معماری و ارزش تست (Canonical Skill package)

```mermaid
flowchart LR
 A["Agent selection and approved installation"] --> B["Candidate destinations (Gemini legacy)"] --> C["Installation and update tests protect existing files and preserve one canonical package; real loader checks remain separate."]
```

تست نصب و به‌روزرسانی از فایل‌های موجود محافظت می‌کند و بسته مرجع واحد را حفظ می‌کند؛ اعتبارسنجی Loader واقعی جداگانه است.
