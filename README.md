# MiniMail — پروژه اول شبکه‌های کامپیوتری

پیاده‌سازی کامل، ساده و خوانای سامانه ایمیل چنددامنه‌ای (**MiniMail**) با **Python 3** (صرفاً با کتابخانه استاندارد و بدون کتابخانه‌های آماده DNS یا SMTP) در بستر **Docker**.

## ساختار پروژه

```text
minimail/
├── docker-compose.yml            # راه‌اندازی nameserver، mail-a، mail-b و reference
├── zones.txt                     # رکوردهای MX و A برای a.test، b.test و c.test
├── .gitignore                    # جلوگیری از commit فایل‌های db و موقت
├── common/
│   ├── protocol.py               # فریم‌بندی 4 بایتی Big-Endian + انتقال فایل و اعتبارسنجی‌ها
│   └── dns_wire.py               # کدگذاری و رمزگشایی باینری استاندارد DNS (RFC 1035)
├── nameserver/
│   ├── Dockerfile
│   └── dns_server.py             # سرور UDP/53 با پشتیبانی A، MX، NXDOMAIN و dig/EDNS0
├── mailserver/
│   ├── Dockerfile                # شامل iproute2 (tc)، tcpdump، procps (pkill) و dnsutils (dig)
│   ├── storage.py                # SQLite (WAL) + PBKDF2-SHA256 با salt + delivery_log دائمی
│   ├── dns_client.py             # کلاینت UDP DNS با کش TTL، مرتب‌سازی MX و سیاست retry (1s x 4)
│   └── server.py                 # سرور TCP/2525 (بخش‌های ۱، ۲ و ۳ کامل)
├── client/
│   ├── Dockerfile
│   └── cli.py                    # کلاینت خط فرمان تعاملی + کلاس MiniMailClient
├── tests/
│   ├── test_part1.py             # تست‌های خودکار بخش ۱ (بدون نیاز به Docker)
│   ├── test_part2.py             # تست‌های خودکار بخش ۲ (بدون نیاز به Docker)
│   ├── test_part3.py             # تست‌های خودکار بخش ۳ (بدون نیاز به Docker)
│   ├── test_docker_all.py        # تست زنده کل سامانه و سازگاری با reference (c.test)
│   └── run_part4_benchmark.py    # انتقال ۱ MiB و ثبت در results/results.csv
├── scripts/
│   ├── netem_on.sh / netem_off.sh
│   ├── capture_start.sh / capture_stop.sh
│   └── run_part4_experiment.sh   # اجرای یکپارچه آزمایش بخش ۴
└── results/
    └── report_template.md        # قالب گزارش ۳ صفحه‌ای Wireshark
```

---

## راهنمای گام‌به‌گام اجرا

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
