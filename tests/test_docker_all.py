"""
End-to-end live test suite against the running Docker Compose stack:
  - mail-a (a.test)    : 127.0.0.1:2525
  - mail-b (b.test)    : 127.0.0.1:2526
  - reference (c.test) : 127.0.0.1:2527

Usage:
  docker compose up -d --build
  PYTHONPATH=. python3 tests/test_docker_all.py
"""

import os
import sys
import tempfile
import uuid

from client.cli import MiniMailClient
from common.protocol import file_metadata

MAIL_A = (os.environ.get("MAIL_A_HOST", "127.0.0.1"), int(os.environ.get("MAIL_A_PORT", "2525")))
MAIL_B = (os.environ.get("MAIL_B_HOST", "127.0.0.1"), int(os.environ.get("MAIL_B_PORT", "2526")))
MAIL_C = (os.environ.get("REF_HOST", "127.0.0.1"), int(os.environ.get("REF_PORT", "2527")))

passed = 0
failed = 0


def check(label: str, cond: bool, detail: object = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"[PASS] {label}")
    else:
        failed += 1
        print(f"[FAIL] {label} -> {detail}")


def main() -> None:
    ca = MiniMailClient(*MAIL_A)
    cb = MiniMailClient(*MAIL_B)
    cc = MiniMailClient(*MAIL_C)

    with tempfile.TemporaryDirectory(prefix="minimail_docker_test_") as tmp:
        payload = os.path.join(tmp, "file_1mib.bin")
        with open(payload, "wb") as f:
            f.write(os.urandom(1_048_576))
        orig = file_metadata(payload)

        # Login to all three servers
        check("Login alice@a.test", ca.login("alice", "alice-pass")["code"] == 200)
        check("Login bob@b.test", cb.login("bob", "bob-pass")["code"] == 200)
        check("Login carol@c.test (reference)", cc.login("carol", "carol-pass")["code"] == 200)

        # 1. Cross-domain text: a.test <-> b.test
        mid_ab = str(uuid.uuid4())
        r, _ = ca.send_mail("bob@b.test", "سلام Bob", "متن آزمایشی از a.test", msg_id=mid_ab)
        check("Text mail a.test -> b.test", r["code"] == 200, r)
        f_ab, _ = cb.fetch_mail(mid_ab, tmp)
        check("Bob fetched Persian mail from Alice", f_ab["code"] == 200 and f_ab["mail"]["from"] == "alice@a.test")

        # 2. Duplicate & conflict check cross-domain
        r_dup, _ = ca.send_mail("bob@b.test", "سلام Bob", "متن آزمایشی از a.test", msg_id=mid_ab)
        check("Duplicate msg_id same content -> 200", r_dup["code"] == 200, r_dup)
        r_conf, _ = ca.send_mail("bob@b.test", "Different", "Changed", msg_id=mid_ab)
        check("Duplicate msg_id different content -> 409", r_conf["code"] == 409, r_conf)

        # 3. Unknown domain & unknown user -> 550
        check("Unknown domain -> 550", ca.send_mail("x@missing.test", "S", "B")[0]["code"] == 550)
        check("Unknown recipient on b.test -> 550", ca.send_mail("nobody@b.test", "S", "B")[0]["code"] == 550)

        # 4. Reference server interoperability: text both ways
        mid_ac = str(uuid.uuid4())
        r, _ = ca.send_mail("carol@c.test", "Interop A->C", "Hello reference!", msg_id=mid_ac)
        check("Text mail a.test -> reference (c.test)", r["code"] == 200, r)
        f_ac, _ = cc.fetch_mail(mid_ac, tmp)
        check("Reference received text mail from a.test", f_ac["code"] == 200 and f_ac["mail"]["from"] == "alice@a.test")

        mid_ca = str(uuid.uuid4())
        r, _ = cc.send_mail("alice@a.test", "Interop C->A", "Hello from reference!", msg_id=mid_ca)
        check("Text mail reference (c.test) -> a.test", r["code"] == 200, r)
        f_ca, _ = ca.fetch_mail(mid_ca, tmp)
        check("a.test received text mail from reference", f_ca["code"] == 200 and f_ca["mail"]["from"] == "carol@c.test")

        # 5. Reference server interoperability: 1 MiB attachment both ways
        mid_att_ac = str(uuid.uuid4())
        r, dur = ca.send_mail("carol@c.test", "1MiB A->C", "Attachment", [payload], msg_id=mid_att_ac)
        check(f"1 MiB attachment a.test -> reference ({dur:.3f}s)", r["code"] == 200, r)
        f_att_ac, saved = cc.fetch_mail(mid_att_ac, tmp)
        check(
            "Reference fetched exact 1 MiB SHA-256",
            f_att_ac["code"] == 200 and len(saved) == 1 and file_metadata(saved[0])["sha256"] == orig["sha256"],
        )

        mid_att_ca = str(uuid.uuid4())
        r, dur = cc.send_mail("alice@a.test", "1MiB C->A", "Attachment back", [payload], msg_id=mid_att_ca)
        check(f"1 MiB attachment reference -> a.test ({dur:.3f}s)", r["code"] == 200, r)
        f_att_ca, saved = ca.fetch_mail(mid_att_ca, tmp)
        check(
            "a.test fetched exact 1 MiB SHA-256 from reference",
            f_att_ca["code"] == 200 and len(saved) == 1 and file_metadata(saved[0])["sha256"] == orig["sha256"],
        )

        ca.quit()
        cb.quit()
        cc.quit()

    print(f"\nSummary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
