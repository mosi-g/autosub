# autosub — جمع‌آوری و تست خودکار کانکیشن‌های رایگان (بدون AI)

هر ۳ ساعت، یک چرخهٔ کامل بدون دخالت مدل:

1. **`collect.py`** — ریپوهای **فعال** GitHub که کانفیگ رایگان می‌گذارند پیدا می‌کند
   (۱۴ ریپوی مرجع ثابت + جست‌وجوی GitHub با فیلتر `pushed` اخیر و حداقل ۲۰ ستاره،
   سقف کل **۱۰۰ ریپو**)، تاربال هر ریپو را می‌گیرد (سقف ۳۰MB)، لینک‌های
   `vless/vmess/trojan/ss/...` را استخراج و تکرارها را حذف می‌کند
   (سقف ۱۰۰۰۰ لینک، سقف هر ریپو ۴۰۰ لینک جدید برای تنوع).
   خروجی: `work/raw_links.txt`
2. **`probe.py`** — سه مرحله:
   - پارس + پروتکل‌های پشتیبانی‌نشده (hy2/tuic/ssr) → حذف
   - **پیش‌فیلتر TCP**: اتصال سریع ۲ ثانیه‌ای به آدرس:پورت (۶۰ نخ)
   - **تست کامل با xray**: برای TLS اول `pinnedPeerCertSha256` با یک handshake
     دستی گرفته می‌شود (در xray 26 گزینهٔ `allowInsecure` حذف شده)، بعد تست
     **HTTP واقعی** (`/generate_204` روی gstatic و cloudflare) و در نهایت
     **UDP واقعی** با DNS روی `SOCKS5 UDP ASSOCIATE`.
     خروجی: `work/probe_results.jsonl` + `work/probe_stats.json`
3. **`publish.py`** — سه مرحلهٔ نهایی:
   - **پایداری**: روی بهترین ۶۰۰ کاندیدای مرحلهٔ ۱ (سریع‌ترها)، هر کدام **۵ تست
     مستقل** (TCP + UDP) می‌خورد؛ فقط ۵/۵ سالم‌ها پایدار محسوب می‌شوند
     (`work/stabilize_results.jsonl` — خودکار و فقط وقتی قدیمی باشد اجرا می‌شود)
   - **تشخیص کشور** با GeoIP آفلاین (`bin/dbip-country-lite.mmdb` + maxminddb)
   - **سهمیهٔ مساوی** `TR=34 / US=33 / DE=33` از ۱۰۰ خروجی؛ کمبود هر کشور از
     مازاد دو کشور دیگر جبران می‌شود؛ ترتیب در فایل چرخشی بین کشورهاست
   - خروجی: `sub/plain.txt` + `sub/<token>` (base64 استاندارد ساب)
   خروجی: `work/publish_stats.json` (شامل `published_countries` و `stable_by_country`)

## سرو

- `serve.py` پشت `autosub-serve.service` (systemd، Restart=always) روی پورت
  **8889**:
  - `http://<ip>:8889/<token>` و `/<token>.txt` → ساب base64
  - `http://<ip>:8889/raw/<token>` → لینک‌های خام
  - `/healthz` → سلامت
- توکن در `config.json` → `sub_token` (مسیرهای بدون توکن 404).

## لینک ساب

لینک ثابت اشتراک (۱۰۰ کانفیگ پایدار، هر ۳ ساعت به‌روز می‌شود):

```text
https://configtester.mosikh98.icu/b7f3c9e21a4d856f0c2e7a19b4d6f8e3
```

جایگزین HTTP (اگر TLS در دسترس نبود):

```text
http://16.192.120.60:8889/b7f3c9e21a4d856f0c2e7a19b4d6f8e3
```

نسخهٔ خام لینک‌ها: همان آدرس با پسوند `.txt` یا مسیر `/raw/`.

## زمان‌بند

```cron
0 */3 * * * /root/autosub/run.sh    # هر ۳ ساعت — با flock بدون هم‌پوشانی
```

لاگ: `logs/run.log` (خودکار کوچک می‌شود).

## بازیابی سریع

```bash
/root/autosub/run.sh          # یک اجرای دستی کامل
tail -f /root/autosub/logs/run.log
cat /root/autosub/work/probe_stats.json
systemctl restart autosub-serve
```

## محدودیت‌های فعلی / نکات

- **موقعیت تست**: این سرور استکهلم (AWS SE) است؛ تست‌ها از بیرون ایران انجام
  می‌شود. برای سنجش واقعی از داخل ایران باید اندپوینت ایرانی وصل شود.
- پروتکل‌های تست‌نشده در نسخهٔ فعلی: `hysteria2`، `tuic`، `ssr`، `wireguard`
  (xray 26 خروجی hysteria دارد ولی بدون auth است).
- `rc4-md5` و کیفرهای حذف‌شدهٔ xray رد می‌شوند (`cipher_unsupported`).
- گواهی `configtester.mosikh98.icu` با acme (ec-384) صادر شده و خودکار تمدید
  می‌شود؛ مسیر: `/root/cert/configtester.mosikh98.icu/` — reloadcmd سرویس را
  ری‌استارت می‌کند.
