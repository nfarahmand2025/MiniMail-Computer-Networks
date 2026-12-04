"""
Part 2 automated tests:
  - Authoritative RFC 1035 UDP Name Server (MX, A, NXDOMAIN, EDNS0/dig compatibility)
  - MX preference sorting (picks lowest preference)
  - DNS TTL caching (HIT before TTL expiry, MISS after expiry)
  - Cross-domain delivery (a.test -> b.test)
  - Destination down -> 451 (no queue), recovery + retry with same msg_id -> 200
  - Duplicate RELAY idempotency (250) & conflicting content (409) preserved even after DELETE
  - Unknown domain / recipient -> 550; HELLO/from mismatch -> 403
"""

import os
import shutil
import socket
import struct
import tempfile
import threading
import time
import unittest
import uuid

from client.cli import MiniMailClient
from common.dns_wire import TYPE_MX, build_query, parse_response
from common.protocol import recv_message, send_message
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


class TestPart2(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mm_p2_")
        self.dir_a = os.path.join(self.tmp, "a")
        self.dir_b = os.path.join(self.tmp, "b")
        os.makedirs(self.dir_a)
        os.makedirs(self.dir_b)

        self.dns_port = free_udp_port()
        self.zones = os.path.join(self.tmp, "zones.txt")
        # Include two MX records for b.test (pref 20 listed before pref 10) to verify preference sorting
        with open(self.zones, "w", encoding="utf-8") as f:
            f.write(
                "a.test        MX 2 10 mail.a.test\n"
                "mail.a.test   A  2 127.0.0.1\n"
                "b.test        MX 2 20 backup.b.test\n"
                "b.test        MX 2 10 mail.b.test\n"
                "backup.b.test A  2 127.0.0.99\n"
                "mail.b.test   A  2 127.0.0.1\n"
            )

        self.ns = MiniNameServer("127.0.0.1", self.dns_port, self.zones)
        self.ns_thread = threading.Thread(target=self.ns.serve_forever, daemon=True)
        self.ns_thread.start()

        self.port_a = free_tcp_port()
        self.port_b = free_tcp_port()

        self.srv_a = MiniMailServer(
            domain="a.test", host="127.0.0.1", port=self.port_a, data_dir=self.dir_a,
            nameserver_ip="127.0.0.1", nameserver_port=self.dns_port,
            relay_port=self.port_b, relay_timeout=3.0,
        )
        self.srv_b = MiniMailServer(
            domain="b.test", host="127.0.0.1", port=self.port_b, data_dir=self.dir_b,
            nameserver_ip="127.0.0.1", nameserver_port=self.dns_port,
            relay_port=self.port_a, relay_timeout=3.0,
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

    def test_01_edns0_dig_compatibility_and_mx_preference_and_ttl_cache(self):
        # Verify EDNS0 packet (as sent by `dig`) works cleanly
        q = build_query(0x4242, "b.test", TYPE_MX)
        edns_q = q[:10] + struct.pack("!H", 1) + q[12:] + b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            s.sendto(edns_q, ("127.0.0.1", self.dns_port))
            resp = parse_response(s.recvfrom(4096)[0])
        self.assertEqual(resp["txid"], 0x4242)
        self.assertEqual(resp["rcode"], 0)
        self.assertEqual(len(resp["answers"]), 2)

        ca = MiniMailClient("127.0.0.1", self.port_a)
        cb = MiniMailClient("127.0.0.1", self.port_b)
        try:
            ca.login("alice", "apw")
            cb.login("bob", "bpw")

            # First mail queries MX + A (picks pref 10 mail.b.test -> 127.0.0.1, NOT backup 127.0.0.99)
            q0 = self.ns.query_count
            self.assertEqual(ca.send_mail("bob@b.test", "1", "First")[0]["code"], 200)
            q1 = self.ns.query_count
            self.assertEqual(q1 - q0, 2)

            # Second mail within TTL -> cache HIT (0 new queries)
            self.assertEqual(ca.send_mail("bob@b.test", "2", "Cached")[0]["code"], 200)
            self.assertEqual(self.ns.query_count, q1)

            # Wait for 2s TTL expiry -> re-queries DNS
            time.sleep(2.2)
            self.assertEqual(ca.send_mail("bob@b.test", "3", "Expired")[0]["code"], 200)
            self.assertEqual(self.ns.query_count - q1, 2)
            self.assertEqual(len(cb.list_inbox()["messages"]), 3)
        finally:
            ca.close()
            cb.close()

    def test_02_destination_down_451_and_recovery_and_550(self):
        ca = MiniMailClient("127.0.0.1", self.port_a)
        try:
            ca.login("alice", "apw")
            self.assertEqual(ca.send_mail("x@no-such.test", "S", "B")[0]["code"], 550)
            self.assertEqual(ca.send_mail("ghost@b.test", "S", "B")[0]["code"], 550)

            self.srv_b.stop()
            self.tb.join(timeout=2)

            mid = str(uuid.uuid4())
            self.assertEqual(ca.send_mail("bob@b.test", "Down", "B", msg_id=mid)[0]["code"], 451)

            # Restart mail-b and retry with exact same msg_id
            self.srv_b = MiniMailServer(
                domain="b.test", host="127.0.0.1", port=self.port_b, data_dir=self.dir_b,
                nameserver_ip="127.0.0.1", nameserver_port=self.dns_port, relay_port=self.port_a,
            )
            self.tb = threading.Thread(target=self.srv_b.serve_forever, daemon=True)
            self.tb.start()
            time.sleep(0.2)

            r_retry, _ = ca.retry_last_send()
            self.assertEqual(r_retry["code"], 200)
            self.assertEqual(r_retry["msg_id"], mid)
        finally:
            ca.close()

    def test_03_relay_protocol_idempotency_and_409_after_delete(self):
        sock = socket.create_connection(("127.0.0.1", self.port_b), timeout=5)
        try:
            mid = str(uuid.uuid4())
            relay = {
                "type": "RELAY", "msg_id": mid, "from": "alice@a.test",
                "to": "bob@b.test", "subject": "Orig", "body": "Body", "attachments": [],
            }
            send_message(sock, relay)
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 403)

            send_message(sock, {"type": "HELLO", "domain": "a.test"})
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 200)

            send_message(sock, dict(relay, **{"from": "eve@evil.test"}))
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 403)

            send_message(sock, relay)
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 250)
            send_message(sock, relay)
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 250)

            cb = MiniMailClient("127.0.0.1", self.port_b)
            cb.login("bob", "bpw")
            self.assertEqual(len(cb.list_inbox()["messages"]), 1)

            # Conflict -> 409
            conflict = dict(relay, subject="Changed")
            send_message(sock, conflict)
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 409)

            # Delete email -> conflict still 409 and identical replay still 250 without re-inserting
            self.assertEqual(cb.delete_mail(mid)["code"], 200)
            send_message(sock, conflict)
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 409)
            send_message(sock, relay)
            self.assertEqual(recv_message(sock, wait_timeout=5)["code"], 250)
            self.assertEqual(cb.list_inbox()["messages"], [])
            cb.close()
        finally:
            sock.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
