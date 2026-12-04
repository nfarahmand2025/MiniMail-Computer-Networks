# MiniMail — پروژه اول شبکه‌های کامپیوتری

پیاده‌سازی کامل، ساده و خوانای سامانه ایمیل چنددامنه‌ای (**MiniMail**) با **Python 3** (صرفاً با کتابخانه استاندارد و بدون کتابخانه‌های آماده DNS یا SMTP) در بستر **Docker**.
## ساختار پروژه

* **docker-compose.yml:** راه‌اندازی هم‌زمان چهار کانتینر `nameserver`، `mail-a`، `mail-b` و `reference` در شبکه داخلی `10.0.0.0/24`.
* **zones.txt:** فایل رکوردهای `MX` و `A` برای دامنه‌های `a.test`، `b.test` و `c.test`.
* **common/:** شامل کدهای مشترک برای فریم‌بندی ۴ بایتی پیام‌های TCP، انتقال فایل پیوست و کدگذاری/رمزگشایی باینری DNS مطابق RFC 1035.
* **nameserver/:** پیاده‌سازی سرور DNS مستقل روی UDP پورت 53 برای پاسخ به پرس‌وجوهای `MX` و `A`.
* **mailserver/:** شامل هسته سرور ایمیل روی TCP پورت 2525، ذخیره‌سازی پایدار در SQLite (همراه با هش PBKDF2 و لاگ تحویل دائمی) و کلاینت DNS با کش مبتنی بر TTL.
* **client/:** کلاینت خط فرمان تعاملی برای ثبت‌نام، ورود، ارسال و دریافت ایمیل و فایل پیوست.
* **tests/:** تست‌های واحد و یکپارچگی بخش‌های ۱ تا ۳، تست زنده سازگاری با سرور مرجع (`c.test`) و اسکریپت بنچمارک بخش ۴.
* **scripts/:** اسکریپت‌های کمکی برای اعمال و حذف `netem` و ضبط ترافیک شبکه با `tcpdump`.
* **results/:** شامل فایل‌های ضبط‌شده شبکه (`.pcap`)، نتایج زمان‌بندی (`results.csv`)، لاگ کانتینرها و گزارش نهایی ۳ صفحه‌ای (`Report.pdf`).## راهنمای گام‌به‌گام اجرا

### ۱. اجرای تست‌های واحد (سریع، بدون نیاز به Docker)
```bash
PYTHONPATH=. python3 -m unittest tests/test_part1.py tests/test_part2.py tests/test_part3.py -v
```

### ۲. بارگذاری Reference Server و اجرای Docker Compose
```bash
docker load -i minimail-reference-1.0.tar.gz
docker compose up -d --build
```
پورت‌ها روی سیستم میزبان:
* `mail-a` (`a.test`): `127.0.0.1:2525` (حساب پیش‌فرض: `alice` / `alice-pass`)
* `mail-b` (`b.test`): `127.0.0.1:2526` (حساب پیش‌فرض: `bob` / `bob-pass`)
* `reference` (`c.test`): `127.0.0.1:2527` (حساب‌ها: `carol` / `carol-pass` و `dave` / `dave-pass`)
* `nameserver`: `10.0.0.10:53/udp` (از میزبان: `127.0.0.1:5300/udp`)

### ۳. کار با کلاینت خط فرمان
```bash
PYTHONPATH=. python3 -m client.cli --host 127.0.0.1 --port 2525
```
دستورات داخل کلاینت: `register`، `login`، `send`، `retry`، `list`، `fetch`، `delete`، `reconnect`، `quit`، `help`.

### ۴. تست DNS با `dig` و تست سازگاری با Reference Server
```bash
docker compose exec mail-a dig @10.0.0.10 -p 53 b.test MX
PYTHONPATH=. python3 tests/test_docker_all.py
```

### ۵. اجرای کامل آزمایش بخش ۴ (Packet Loss + Wireshark pcap + `results.csv`)
```bash
bash scripts/run_part4_experiment.sh
```
خروجی‌ها در پوشه `results/` ذخیره می‌شوند (`results.csv`، `capture_normal.pcap`، `capture_loss.pcap` و لاگ سرویس‌ها).
