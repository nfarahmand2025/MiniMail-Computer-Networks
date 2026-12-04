"""
Thread-safe UDP DNS Client (RFC 1035) with TTL cache and retry policy:
  - 1.0s timeout per UDP query
  - Up to 3 retries (4 total attempts)
  - Caches MX and A answers until TTL expires
  - Selects lowest-preference MX record
  - Raises DNSNotFoundError (550) on NXDOMAIN / missing record
  - Raises DNSTemporaryError (451) on timeout / unreachable name server
"""

import logging
import random
import socket
import threading
import time
from typing import Any, Dict, List, Tuple

from common.dns_wire import (
    DNSWireError,
    RCODE_NXDOMAIN,
    RCODE_OK,
    TYPE_A,
    TYPE_MX,
    TYPE_NAMES,
    build_query,
    parse_response,
)

log = logging.getLogger("mailserver.dns")


class DNSNotFoundError(Exception):
    """Permanent DNS failure (NXDOMAIN or no MX/A record) -> 550."""


class DNSTemporaryError(Exception):
    """Temporary DNS failure (timeout or server unreachable) -> 451."""


class DNSClient:
    def __init__(
        self,
        nameserver_ip: str,
        nameserver_port: int = 53,
        timeout: float = 1.0,
        max_retries: int = 3,
    ):
        self.nameserver_ip = nameserver_ip
        self.nameserver_port = nameserver_port
        self.timeout = timeout
        self.max_retries = max_retries
        self._lock = threading.Lock()
        # (domain_lower, qtype) -> (records, expire_monotonic)
        self._cache: Dict[Tuple[str, int], Tuple[List[Dict[str, Any]], float]] = {}

    def _cache_get(self, domain: str, qtype: int) -> Tuple[bool, List[Dict[str, Any]]]:
        key = (domain, qtype)
        now = time.monotonic()
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                return False, []
            records, expires_at = entry
            if now < expires_at:
                return True, records
            del self._cache[key]
            return False, []

    def _cache_put(self, domain: str, qtype: int, records: List[Dict[str, Any]]) -> None:
        if not records:
            return
        ttl = min(max(0, int(r["ttl"])) for r in records)
        if ttl <= 0:
            return
        with self._lock:
            self._cache[(domain, qtype)] = (records, time.monotonic() + ttl)

    def query(self, domain: str, qtype: int) -> List[Dict[str, Any]]:
        norm = domain.rstrip(".").lower()
        qtype_name = TYPE_NAMES.get(qtype, str(qtype))

        hit, cached = self._cache_get(norm, qtype)
        if hit:
            log.info("DNS cache HIT: %s %s", norm, qtype_name)
            return cached

        log.info("DNS cache MISS: querying %s:%d for %s %s", self.nameserver_ip, self.nameserver_port, norm, qtype_name)
        last_error = "timeout"

        for attempt in range(1, self.max_retries + 2):
            txid = random.randint(0, 0xFFFF)
            packet = build_query(txid, norm, qtype)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.sendto(packet, (self.nameserver_ip, self.nameserver_port))
                deadline = time.monotonic() + self.timeout
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise socket.timeout("DNS query timed out")
                    sock.settimeout(remaining)
                    raw, _ = sock.recvfrom(4096)
                    try:
                        resp = parse_response(raw)
                    except DNSWireError as exc:
                        last_error = str(exc)
                        continue
                    if resp["txid"] != txid:
                        continue

                    if resp["rcode"] == RCODE_NXDOMAIN:
                        raise DNSNotFoundError(f"Domain not found: {norm}")
                    if resp["rcode"] != RCODE_OK:
                        raise DNSTemporaryError(f"DNS server error rcode={resp['rcode']}")

                    answers = [a for a in resp["answers"] if a["type"] == qtype]
                    if not answers:
                        raise DNSNotFoundError(f"No {qtype_name} record for {norm}")

                    self._cache_put(norm, qtype, answers)
                    log.info("DNS resolved %s %s -> %s", norm, qtype_name, answers)
                    return answers
            except (DNSNotFoundError, DNSTemporaryError):
                raise
            except (socket.timeout, OSError) as exc:
                last_error = str(exc)
                log.warning("DNS attempt %d failed for %s %s: %s", attempt, norm, qtype_name, exc)
            finally:
                sock.close()

        raise DNSTemporaryError(f"Name server did not respond ({last_error})")

    def resolve_mail_server(self, domain: str) -> str:
        """Resolve destination domain -> lowest-preference MX host -> IPv4 address."""
        mx_records = self.query(domain, TYPE_MX)
        best_mx = min(mx_records, key=lambda r: (r["preference"], r["exchange"]))
        a_records = self.query(best_mx["exchange"], TYPE_A)
        return a_records[0]["ip"]
