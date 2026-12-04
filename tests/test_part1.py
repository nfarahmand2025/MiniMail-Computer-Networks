"""
Part 1 automated tests:
  - Auth & state machine (REGISTER/LOGIN/QUIT, 400/401/403/409, salted PBKDF2 in SQLite)
  - TCP framing (1-byte split, coalesced frames, oversized frame -> 400 + close, bad JSON -> 400, UTF-8 Persian)
  - SEND/LIST/FETCH/DELETE, strict UUID validation (400), cross-user access control (404)
  - Persistence across full server restart
  - Concurrency with 6 simultaneous clients while 1 stalled client holds a half-header
"""

import json
import os
import shutil
import socket
import sqlite3
import struct
import tempfile
import threading
import time
import unittest
import uuid

from client.cli import MiniMailClient
from common.protocol import recv_message, send_message
from mailserver.server import MiniMailServer


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestPart1(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mm_p1_")
        self.port = free_tcp_port()
        self.server = MiniMailServer(
            domain="a.test", host="127.0.0.1", port=self.port,
            data_dir=self.tmp, nameserver_ip="127.0.0.1", nameserver_port=5353,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        time.sleep(0.15)

    def tearDown(self):
        self.server.stop()
        self.thread.join(timeout=2)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_auth_and_state_machine(self):
        c = MiniMailClient("127.0.0.1", self.port)
        try:
            self.assertEqual(c.list_inbox()["code"], 403)
            self.assertEqual(c.register("alice", "pass123")["code"], 200)
            self.assertEqual(c.register("alice", "other")["code"], 409)
            self.assertEqual(c.register("bad@user", "pw")["code"], 400)
            self.assertEqual(c.register("bob", "")["code"], 400)
            self.assertEqual(c.list_inbox()["code"], 403)  # REGISTER does not auto-login
            self.assertEqual(c.login("alice", "wrong")["code"], 401)
            self.assertEqual(c.login("ghost", "pass123")["code"], 401)
            self.assertEqual(c.login("alice", "pass123")["code"], 200)
            self.assertEqual(c.login("alice", "pass123")["code"], 403)
            self.assertEqual(c.register("charlie", "pw")["code"], 403)

            # Ensure password is hashed with salt in SQLite (no plaintext)
            conn = sqlite3.connect(os.path.join(self.tmp, "minimail.db"))
            salt, pw_hash = conn.execute(
                "SELECT salt, password_hash FROM users WHERE username='alice'"
            ).fetchone()
            conn.close()
            self.assertEqual(len(salt), 16)
            self.assertNotIn(b"pass123", pw_hash)

            self.assertEqual(c.quit()["code"], 200)
        finally:
            c.close()

    def test_02_framing_errors_and_persian_utf8(self):
        # 1) Oversized frame -> 400 + server closes connection
        s_big = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            s_big.sendall(struct.pack("!I", 2_000_000))
            self.assertEqual(recv_message(s_big, wait_timeout=5)["code"], 400)
            self.assertEqual(s_big.recv(1), b"")
        finally:
            s_big.close()

        # 2) Split bytes, coalesced frames, bad JSON, unknown cmd, and Persian UTF-8
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            raw_reg = json.dumps({"type": "REGISTER", "user": "alice", "password": "pw"}).encode("utf-8")
            frame_reg = struct.pack("!I", len(raw_reg)) + raw_reg
            for b in frame_reg:
                sock.sendall(bytes([b]))
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 200)

            # Coalesced LOGIN + LIST in a single sendall
            f_login = json.dumps({"type": "LOGIN", "user": "alice", "password": "pw"}).encode("utf-8")
            f_list = json.dumps({"type": "LIST"}).encode("utf-8")
            sock.sendall(
                struct.pack("!I", len(f_login)) + f_login
                + struct.pack("!I", len(f_list)) + f_list
            )
            self.assertEqual(recv_message(sock, wait_timeout=5), {"type": "LOGIN", "code": 200})
            self.assertEqual(recv_message(sock, wait_timeout=5), {"type": "LIST", "code": 200, "messages": []})

            # Bad JSON & JSON array -> ERROR 400 and connection stays alive
            sock.sendall(struct.pack("!I", 5) + b"{oops")
            r_bad = recv_message(sock, wait_timeout=5)
            self.assertEqual((r_bad["type"], r_bad["code"]), ("ERROR", 400))

            sock.sendall(struct.pack("!I", 5) + b"[1,2]")
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 400)

            # Lowercase command -> ERROR 400
            send_message(sock, {"type": "list"})
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 400)

            # Persian UTF-8 mail
            mid = str(uuid.uuid4())
            send_message(sock, {
                "type": "SEND", "msg_id": mid, "to": "alice@a.test",
                "subject": "سلام دنیا", "body": "متن فارسی آزمایشی", "attachments": [],
            })
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 200)
            send_message(sock, {"type": "FETCH", "msg_id": mid})
            fetched = recv_message(sock, wait_timeout=5)
            self.assertEqual(fetched["mail"]["subject"], "سلام دنیا")
            self.assertEqual(fetched["mail"]["body"], "متن فارسی آزمایشی")
        finally:
            sock.close()

    def test_03_mailbox_uuid_validation_and_access_control(self):
        c1 = MiniMailClient("127.0.0.1", self.port)
        c2 = MiniMailClient("127.0.0.1", self.port)
        try:
            c1.register("alice", "apw")
            c1.register("bob", "bpw")
            c1.login("alice", "apw")
            c2.login("bob", "bpw")

            # Strict UUID validation -> 400 (NOT 404!)
            self.assertEqual(c2.fetch_mail("not-a-uuid")[0]["code"], 400)
            self.assertEqual(c2.delete_mail("12345")["code"], 400)
            self.assertEqual(c1.send_mail("bob@a.test", "S", "B", msg_id="bad-id")[0]["code"], 400)

            # Nonexistent local user -> 550
            self.assertEqual(c1.send_mail("nobody@a.test", "S", "B")[0]["code"], 550)

            # Valid send alice -> bob
            mid = str(uuid.uuid4())
            self.assertEqual(c1.send_mail("bob@a.test", "Hi", "Body", msg_id=mid)[0]["code"], 200)

            # Cross-user access denied -> 404
            self.assertEqual(c1.fetch_mail(mid)[0]["code"], 404)
            self.assertEqual(c1.delete_mail(mid)["code"], 404)

            # LIST -> strict boolean False, FETCH -> True, DELETE -> 200 then 404
            msgs = c2.list_inbox()["messages"]
            self.assertEqual(len(msgs), 1)
            self.assertIs(msgs[0]["read"], False)
            self.assertEqual(msgs[0]["from"], "alice@a.test")

            self.assertIs(c2.fetch_mail(mid)[0]["mail"]["read"], True)
            self.assertIs(c2.list_inbox()["messages"][0]["read"], True)
            self.assertEqual(c2.delete_mail(mid)["code"], 200)
            self.assertEqual(c2.fetch_mail(mid)[0]["code"], 404)
            self.assertEqual(c2.delete_mail(mid)["code"], 404)
        finally:
            c1.close()
            c2.close()

    def test_04_persistence_across_restart(self):
        c = MiniMailClient("127.0.0.1", self.port)
        mid = str(uuid.uuid4())
        try:
            c.register("alice", "apw")
            c.register("bob", "bpw")
            c.login("alice", "apw")
            c.send_mail("bob@a.test", "Persist", "Check", msg_id=mid)
            c.quit()
            c.login("bob", "bpw")
            c.fetch_mail(mid)
            c.quit()
        finally:
            c.close()

        self.server.stop()
        self.thread.join(timeout=2)
        self.server = MiniMailServer(
            domain="a.test", host="127.0.0.1", port=self.port,
            data_dir=self.tmp, nameserver_ip="127.0.0.1", nameserver_port=5353,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        time.sleep(0.15)

        c2 = MiniMailClient("127.0.0.1", self.port)
        try:
            self.assertEqual(c2.login("bob", "bpw")["code"], 200)
            msgs = c2.list_inbox()["messages"]
            self.assertEqual(len(msgs), 1)
            self.assertEqual(msgs[0]["msg_id"], mid)
            self.assertIs(msgs[0]["read"], True)
        finally:
            c2.close()

    def test_05_concurrency_with_stalled_peer(self):
        # One stalled peer sends half a header and pauses; 6 other clients must work normally
        stalled = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        stalled.sendall(b"\x00\x00")
        errors = []

        def worker(i: int):
            c = MiniMailClient("127.0.0.1", self.port)
            try:
                user = f"user{i}"
                assert c.register(user, f"pw{i}")["code"] == 200
                assert c.login(user, f"pw{i}")["code"] == 200
                for j in range(3):
                    assert c.send_mail(f"{user}@a.test", f"S{j}", f"B{i}-{j}")[0]["code"] == 200
                assert len(c.list_inbox()["messages"]) == 3
                assert c.quit()["code"] == 200
            except Exception as exc:
                errors.append(exc)
            finally:
                c.close()

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        stalled.close()
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
