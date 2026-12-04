"""
Part 3 automated tests (Attachments & Failure Modes):
  - 1 MiB binary + 0-byte empty attachment cross-domain (SEND -> RELAY -> FETCH)
  - SHA-256 mismatch on 1st of 2 attachments -> drains 2nd attachment, replies 451, keeps connection OPEN
  - Truncated upload -> server times out, cleans tmp files, closes connection
  - Client disconnect mid-upload & destination disconnect mid-relay -> 451 + cleanup
"""

import hashlib
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
import uuid

from client.cli import MiniMailClient
from common.protocol import file_metadata, recv_message, send_message
from mailserver.server import MiniMailServer
from nameserver.dns_server import MiniNameServer


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestPart3(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mm_p3_")
        self.dir_a = os.path.join(self.tmp, "a")
        self.dir_b = os.path.join(self.tmp, "b")
        self.dl = os.path.join(self.tmp, "dl")
        os.makedirs(self.dir_a)
        os.makedirs(self.dir_b)
        os.makedirs(self.dl)

        self.dns_port = free_udp_port()
        self.zones = os.path.join(self.tmp, "zones.txt")
        with open(self.zones, "w", encoding="utf-8") as f:
            f.write(
                "a.test      MX 30 10 mail.a.test\n"
                "mail.a.test A  30 127.0.0.1\n"
                "b.test      MX 30 10 mail.b.test\n"
                "mail.b.test A  30 127.0.0.1\n"
            )

        self.ns = MiniNameServer("127.0.0.1", self.dns_port, self.zones)
        self.ns_thread = threading.Thread(target=self.ns.serve_forever, daemon=True)
        self.ns_thread.start()

        self.port_a = free_tcp_port()
        self.port_b = free_tcp_port()

        self.srv_a = MiniMailServer(
            domain="a.test", host="127.0.0.1", port=self.port_a, data_dir=self.dir_a,
            nameserver_ip="127.0.0.1", nameserver_port=self.dns_port,
            relay_port=self.port_b, relay_timeout=3.0, transfer_timeout=2.0,
        )
        self.srv_b = MiniMailServer(
            domain="b.test", host="127.0.0.1", port=self.port_b, data_dir=self.dir_b,
            nameserver_ip="127.0.0.1", nameserver_port=self.dns_port,
            relay_port=self.port_a, relay_timeout=3.0, transfer_timeout=2.0,
        )
        self.srv_a.seed_accounts("alice:apw")
        self.srv_b.seed_accounts("bob:bpw")

        self.ta = threading.Thread(target=self.srv_a.serve_forever, daemon=True)
        self.tb = threading.Thread(target=self.srv_b.serve_forever, daemon=True)
        self.ta.start()
        self.tb.start()
        time.sleep(0.2)

    def tearDown(self):
        self.srv_a.stop()
        self.srv_b.stop()
        self.ns.stop()
        self.ta.join(timeout=2)
        self.tb.join(timeout=2)
        self.ns_thread.join(timeout=2)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_1mib_and_empty_attachment_cross_domain(self):
        f1 = os.path.join(self.tmp, "payload_1mib.bin")
        with open(f1, "wb") as f:
            f.write(os.urandom(1_048_576))
        f2 = os.path.join(self.tmp, "empty.txt")
        open(f2, "wb").close()

        m1, m2 = file_metadata(f1), file_metadata(f2)
        self.assertEqual(m1["size"], 1_048_576)
        self.assertEqual(m2["sha256"], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

        ca = MiniMailClient("127.0.0.1", self.port_a)
        cb = MiniMailClient("127.0.0.1", self.port_b)
        try:
            ca.login("alice", "apw")
            cb.login("bob", "bpw")
            mid = str(uuid.uuid4())
            resp, _ = ca.send_mail("bob@b.test", "Files", "Body", [f1, f2], msg_id=mid)
            self.assertEqual(resp["code"], 200)

            fetched, saved = cb.fetch_mail(mid, download_dir=self.dl)
            self.assertEqual(fetched["code"], 200)
            self.assertEqual(file_metadata(saved[0])["sha256"], m1["sha256"])
            self.assertEqual(file_metadata(saved[1])["sha256"], m2["sha256"])
            self.assertEqual(os.listdir(os.path.join(self.dir_a, "tmp")), [])
            self.assertEqual(os.listdir(os.path.join(self.dir_b, "tmp")), [])
        finally:
            ca.close()
            cb.close()

    def test_02_bad_hash_returns_451_and_keeps_connection_open(self):
        sock = socket.create_connection(("127.0.0.1", self.port_a), timeout=5)
        try:
            send_message(sock, {"type": "LOGIN", "user": "alice", "password": "apw"})
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 200)

            b1, b2 = b"hello", b"second file"
            mid = str(uuid.uuid4())
            send_message(sock, {
                "type": "SEND", "msg_id": mid, "to": "alice@a.test",
                "subject": "Bad", "body": "",
                "attachments": [
                    {"name": "bad.txt", "size": len(b1), "sha256": "0" * 64},
                    {"name": "ok.txt", "size": len(b2), "sha256": hashlib.sha256(b2).hexdigest()},
                ],
            })
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 202)
            sock.sendall(b1 + b2)

            r = recv_message(sock, wait_timeout=5)
            self.assertEqual(r["code"], 451)
            self.assertEqual(r["msg_id"], mid)

            # Connection MUST stay open and aligned
            send_message(sock, {"type": "LIST"})
            r_list = recv_message(sock, wait_timeout=5)
            self.assertEqual(r_list["code"], 200)
            self.assertEqual(r_list["messages"], [])
            self.assertEqual(os.listdir(os.path.join(self.dir_a, "tmp")), [])
        finally:
            sock.close()

    def test_03_truncated_upload_times_out_and_closes(self):
        sock = socket.create_connection(("127.0.0.1", self.port_a), timeout=5)
        try:
            send_message(sock, {"type": "LOGIN", "user": "alice", "password": "apw"})
            recv_message(sock, wait_timeout=5)
            send_message(sock, {
                "type": "SEND", "msg_id": str(uuid.uuid4()), "to": "alice@a.test",
                "subject": "Short", "body": "",
                "attachments": [{"name": "a.bin", "size": 1000, "sha256": "1" * 64}],
            })
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 202)
            sock.sendall(b"x" * 100)
            sock.settimeout(4.0)
            self.assertEqual(sock.recv(1024), b"")
        finally:
            sock.close()
        time.sleep(0.1)
        self.assertEqual(os.listdir(os.path.join(self.dir_a, "tmp")), [])

    def test_04_disconnect_mid_upload_and_mid_relay(self):
        # 1) Client drops mid-upload
        s = socket.create_connection(("127.0.0.1", self.port_a), timeout=5)
        send_message(s, {"type": "LOGIN", "user": "alice", "password": "apw"})
        recv_message(s, wait_timeout=5)
        send_message(s, {
            "type": "SEND", "msg_id": str(uuid.uuid4()), "to": "alice@a.test",
            "subject": "Drop", "body": "",
            "attachments": [{"name": "a.bin", "size": 50000, "sha256": "2" * 64}],
        })
        recv_message(s, wait_timeout=5)
        s.sendall(b"part")
        s.close()
        time.sleep(0.2)
        self.assertEqual(os.listdir(os.path.join(self.dir_a, "tmp")), [])

        # 2) Destination drops right after 202 during RELAY -> client gets 451
        self.srv_b.stop()
        self.tb.join(timeout=2)

        def flaky_dest():
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", self.port_b))
            srv.listen(1)
            srv.settimeout(5)
            try:
                conn, _ = srv.accept()
                recv_message(conn, wait_timeout=5)
                send_message(conn, {"type": "HELLO", "code": 200})
                rel = recv_message(conn, wait_timeout=5)
                send_message(conn, {"type": "RELAY", "code": 202, "msg_id": rel["msg_id"]})
                conn.recv(1024)
                conn.close()
            finally:
                srv.close()

        t = threading.Thread(target=flaky_dest, daemon=True)
        t.start()
        time.sleep(0.1)

        f = os.path.join(self.tmp, "big.bin")
        with open(f, "wb") as fh:
            fh.write(os.urandom(200_000))

        ca = MiniMailClient("127.0.0.1", self.port_a)
        try:
            ca.login("alice", "apw")
            self.assertEqual(ca.send_mail("bob@b.test", "Drop", "B", [f])[0]["code"], 451)
        finally:
            ca.close()
            t.join(timeout=3)
        self.assertEqual(os.listdir(os.path.join(self.dir_a, "tmp")), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
