# MiniMail — پروژه اول شبکه‌های کامپیوتری

<div dir="rtl">

# پروژه اول شبکه‌های کامپیوتری — MiniMail

پیاده‌سازی کامل، ساده و خوانای سامانه ایمیل چنددامنه‌ای (MiniMail) با Python 3 (صرفاً با کتابخانه استاندارد و بدون کتابخانه‌های آماده DNS یا SMTP) در بستر Docker.

## ساختار پروژه

- تنظیمات اجرا در فایل `docker-compose.yml`: راه‌اندازی هم‌زمان 4 کانتینر `nameserver`، `mail-a`، `mail-b` و `reference` در شبکه داخلی `10.0.0.0/24`.

- رکوردهای DNS در فایل `zones.txt`: تعریف رکوردهای `MX` و `A` برای دامنه‌های `a.test`، `b.test` و `c.test`.

- کدهای مشترک در پوشه `common/`: فریم‌بندی 4 بایتی پیام‌های TCP، انتقال فایل پیوست و کدگذاری/رمزگشایی باینری DNS مطابق RFC 1035.

- سرور نام در پوشه `nameserver/`: پیاده‌سازی سرور DNS مستقل روی UDP پورت 53 برای پاسخ به پرس‌وجوهای `MX` و `A`.

- هسته ایمیل در پوشه `mailserver/`: سرور ایمیل روی TCP پورت 2525، ذخیره‌سازی پایدار در SQLite (همراه با هش PBKDF2 و لاگ تحویل دائمی) و کلاینت DNS با کش مبتنی بر TTL.

- رابط کاربری در پوشه `client/`: کلاینت خط فرمان تعاملی برای ثبت‌نام، ورود، ارسال و دریافت ایمیل و فایل پیوست.

- مجموعه آزمون‌ها در پوشه `tests/`: تست‌های واحد و یکپارچگی بخش‌های 1 تا 3، تست زنده سازگاری با سرور مرجع (`c.test`) و اسکریپت بنچمارک بخش 4.

- اسکریپت‌های شبکه در پوشه `scripts/`: ابزارهای کمکی برای اعمال و حذف `netem` و ضبط ترافیک با `tcpdump`.

- خروجی‌ها و گزارش در پوشه `results/`: فایل‌های ضبط‌شده شبکه (`.pcap`)، نتایج زمان‌بندی (`results.csv`)، لاگ کانتینرها و گزارش نهایی 3 صفحه‌ای (`Report.pdf`).

## راهنمای گام‌به‌گام اجرا

### 1. اجرای تست‌های واحد (بخش‌های 1 تا 3)

</div>

```bash
PYTHONPATH=. python3 -m unittest tests/test_part1.py tests/test_part2.py tests/test_part3.py -v
### 1. اجرای تست‌های واحد (سریع، بدون نیاز به Docker)
```bash
PYTHONPATH=. python3 -m unittest tests/test_part1.py tests/test_part2.py tests/test_part3.py -v
```

### 2. بارگذاری Reference Server و اجرای Docker Compose
```bash
docker load -i minimail-reference-1.0.tar.gz
docker compose up -d --build
```
پورت‌ها روی سیستم میزبان:
* `mail-a` (`a.test`): `127.0.0.1:2525` (حساب پیش‌فرض: `alice` / `alice-pass`)
* `mail-b` (`b.test`): `127.0.0.1:2526` (حساب پیش‌فرض: `bob` / `bob-pass`)
* `reference` (`c.test`): `127.0.0.1:2527` (حساب‌ها: `carol` / `carol-pass` و `dave` / `dave-pass`)
* `nameserver`: `10.0.0.10:53/udp` (از میزبان: `127.0.0.1:5300/udp`)

### 3. کار با کلاینت خط فرمان
```bash
PYTHONPATH=. python3 -m client.cli --host 127.0.0.1 --port 2525
```
دستورات داخل کلاینت: `register`، `login`، `send`، `retry`، `list`، `fetch`، `delete`، `reconnect`، `quit`، `help`.

### 4. تست DNS با `dig` و تست سازگاری با Reference Server
```bash
docker compose exec mail-a dig @10.0.0.10 -p 53 b.test MX
PYTHONPATH=. python3 tests/test_docker_all.py
```

### 5. اجرای کامل آزمایش بخش 4 (Packet Loss + Wireshark pcap + `results.csv`)
```bash
bash scripts/run_part4_experiment.sh
```
خروجی‌ها در پوشه `results/` ذخیره می‌شوند (`results.csv`، `capture_normal.pcap`، `capture_loss.pcap` و لاگ سرویس‌ها).
