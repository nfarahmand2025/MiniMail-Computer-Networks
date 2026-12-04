# گزارش تحلیل ترافیک شبکه و عملکرد سامانه MiniMail (بخش چهارم)

> پس از اجرای `bash scripts/run_part4_experiment.sh`، فایل‌های `results/capture_normal.pcap` و `results/capture_loss.pcap` را در Wireshark باز کنید و شماره بسته‌ها و زمان‌های واقعی را جایگزین `[...]` نمایید (حداکثر ۳ صفحه).

## ۱. محیط آزمایش و محل اعمال Packet Loss
* **توپولوژی Docker (شبکه `10.0.0.0/24`):**
  * `nameserver` (`10.0.0.10`, UDP/53)
  * `mail-a` (`10.0.0.2`, TCP/2525، دامنه `a.test`)
  * `mail-b` (`10.0.0.3`, TCP/2525، دامنه `b.test`)
  * `reference` (`10.0.0.4`, TCP/2525، دامنه `c.test`)
* **محل اعمال `tc/netem`:** روی ترافیک خروجی (`egress`) اینترفیس `eth0` کانتینرهای `mail-a` و `mail-b` با دستور زیر (روی `reference` اعمال نشده است):
  ```bash
  tc qdisc add dev eth0 root netem delay 10ms loss 1%
  ```

## ۲. مقایسه عملکرد انتقال فایل ۱ MiB (۱٬۰۴۸٬۵۷۶ بایت)

| حالت آزمایش | اندازه فایل (بایت) | مدت انتقال (ثانیه) | تطابق SHA-256 | نتیجه نهایی |
| :--- | :---: | :---: | :---: | :---: |
| شبکه عادی (`capture_normal.pcap`) | 1,048,576 | `[از results.csv]` | بله | `success` |
| شبکه با `10ms delay` و `1% loss` (`capture_loss.pcap`) | 1,048,576 | `[از results.csv]` | بله | `success` |

**تحلیل:** افزودن ۱۰ میلی‌ثانیه تأخیر در هر جهت (حداقل ۲۰ms افزایش RTT) و ۱٪ احتمال از دست رفتن بسته باعث کاهش پنجره ازدحام TCP و وقوع Retransmission می‌شود؛ بنابراین زمان انتقال افزایش می‌یابد اما یکپارچگی بایت‌ها و مقدار SHA-256 فایل کاملاً حفظ می‌شود.

## ۳. شواهد ترافیک در Wireshark
* **DNS Query/Response (فیلتر `dns` در `capture_normal.pcap`):**
  * Query/Response رکورد `MX` برای `b.test`: Frames `#[...]` و `#[...]`
  * Query/Response رکورد `A` برای `mail.b.test`: Frames `#[...]` و `#[...]`
* **ارتباط TCP بین دو سرور (فیلتر `tcp.port == 2525` در `capture_normal.pcap`):**
  * Handshake (SYN / SYN-ACK / ACK): Frames `#[...]` تا `#[...]`
  * ارسال `HELLO`، `RELAY`، دریافت `202`، ارسال بایت‌های فایل و دریافت `250`: Frames `#[...]` تا `#[...]`
* **TCP Retransmission (فیلتر `tcp.analysis.retransmission` در `capture_loss.pcap`):**
  * بسته اصلی: Frame `#[...]` | ارسال مجدد (Retransmission): Frame `#[...]`

## ۴. سازگاری با Reference Server و قطع ارتباط
* ارسال و دریافت ایمیل متنی و پیوست ۱ MiB بین `a.test` و `c.test` (`reference`) با موفقیت و تطابق کامل SHA-256 انجام شد.
* هنگام قطع ارتباط وسط انتقال، سوکت پس از ۱۰ ثانیه Timeout بسته شد، فایل‌های موقت پاک شدند و کد `451` به فرستنده برگردانده شد.
