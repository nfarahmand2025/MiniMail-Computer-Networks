"""
MiniMail Authoritative UDP Name Server (RFC 1035).
Reads MX and A records from zones.txt and serves UDP port 53.
No email or attachment data passes through this server.
"""

import logging
import os
import socket
import struct
import threading
from typing import Any, Dict, List, Set, Tuple

from common.dns_wire import (
    CLASS_IN,
    DNSWireError,
    RCODE_FORMERR,
    RCODE_NOTIMP,
    RCODE_NXDOMAIN,
    RCODE_OK,
    TYPE_A,
    TYPE_MX,
    TYPE_NAMES,
    build_response,
    parse_query,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [nameserver] %(message)s",
)
log = logging.getLogger("nameserver")


def load_zone(path: str) -> Tuple[Dict[Tuple[str, int], List[Dict[str, Any]]], Set[str]]:
    """
    Read zones.txt and return:
      - records[(name, qtype)] -> list of RR dicts
      - known_names -> set of all domain names present in zones.txt
    """
    records: Dict[Tuple[str, int], List[Dict[str, Any]]] = {}
    known_names: Set[str] = set()

    with open(path, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, start=1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) < 4:
                raise ValueError(f"zones.txt line {lineno}: expected at least 4 columns")

            name = parts[0].rstrip(".").lower()
            kind = parts[1].upper()
            ttl = int(parts[2])
            values = parts[3:]
            if ttl < 0:
                raise ValueError(f"zones.txt line {lineno}: negative TTL")

            known_names.add(name)
            if kind == "A" and len(values) == 1:
                socket.inet_aton(values[0])  # validate IPv4
                records.setdefault((name, TYPE_A), []).append({
                    "name": name, "type": TYPE_A, "ttl": ttl, "ip": values[0],
                })
            elif kind == "MX" and len(values) == 2:
                pref = int(values[0])
                exchange = values[1].rstrip(".").lower()
                if not (0 <= pref <= 65535):
                    raise ValueError(f"zones.txt line {lineno}: invalid MX preference")
                records.setdefault((name, TYPE_MX), []).append({
                    "name": name, "type": TYPE_MX, "ttl": ttl,
                    "preference": pref, "exchange": exchange,
                })
            else:
                raise ValueError(f"zones.txt line {lineno}: unsupported/malformed {kind!r} record")

    return records, known_names


class MiniNameServer:
    def __init__(self, host: str, port: int, zones_file: str):
        self.host = host
        self.port = port
        self.zones_file = zones_file
        self.records, self.known_names = load_zone(zones_file)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._stop = threading.Event()
        self.query_count = 0

    def handle_packet(self, data: bytes, addr: Tuple[str, int]) -> bytes:
        q = parse_query(data)
        self.query_count += 1
        txid, flags = q["txid"], q["flags"]
        qname, qtype, qclass = q["qname"], q["qtype"], q["qclass"]

        if q["opcode"] != 0:
            return build_response(txid, flags, qname, qtype, qclass, RCODE_NOTIMP, [])

        if qclass != CLASS_IN:
            return build_response(txid, flags, qname, qtype, qclass, RCODE_OK, [])

        answers = self.records.get((qname, qtype), [])
        if answers or qname in self.known_names:
            rcode = RCODE_OK       # OK (or NODATA if domain exists without this record type)
        else:
            rcode = RCODE_NXDOMAIN # Domain does not exist

        log.info(
            "Query #%d from %s:%d | %s %s -> rcode=%d answers=%d",
            self.query_count, addr[0], addr[1],
            qname, TYPE_NAMES.get(qtype, str(qtype)), rcode, len(answers),
        )
        return build_response(txid, flags, qname, qtype, qclass, rcode, answers)

    def serve_forever(self) -> None:
        self.sock.bind((self.host, self.port))
        self.sock.settimeout(0.5)
        ip, port = self.sock.getsockname()
        log.info("Listening on %s:%d (UDP), loaded %d record keys", ip, port, len(self.records))
        try:
            while not self._stop.is_set():
                try:
                    data, addr = self.sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    if self._stop.is_set():
                        break
                    raise

                try:
                    self.sock.sendto(self.handle_packet(data, addr), addr)
                except DNSWireError as exc:
                    log.warning("Malformed DNS packet from %s: %s", addr, exc)
                    if len(data) >= 12:
                        txid, req_flags = struct.unpack("!HH", data[:4])
                        err = struct.pack("!HHHHHH", txid, 0x8000 | (req_flags & 0x0100) | RCODE_FORMERR, 0, 0, 0, 0)
                        try:
                            self.sock.sendto(err, addr)
                        except OSError:
                            pass
                except Exception:
                    log.exception("Unexpected error answering %s", addr)
        finally:
            self.sock.close()
            log.info("Stopped.")

    def stop(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


def main() -> None:
    server = MiniNameServer(
        host=os.environ.get("DNS_HOST", "0.0.0.0"),
        port=int(os.environ.get("DNS_PORT", "53")),
        zones_file=os.environ.get("ZONES_FILE", "/app/zones.txt"),
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.stop()


if __name__ == "__main__":
    main()
