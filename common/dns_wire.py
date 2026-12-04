"""
Simple RFC 1035 binary DNS codec using Python standard library only.
Supports single-question A (1) and MX (15) queries and responses,
including pointer compression on decode and EDNS0 queries from `dig`.
"""

import socket
import struct
from typing import Any, Dict, List, Tuple

TYPE_A = 1
TYPE_MX = 15
CLASS_IN = 1

RCODE_OK = 0
RCODE_FORMERR = 1
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4

TYPE_NAMES = {TYPE_A: "A", TYPE_MX: "MX"}


class DNSWireError(ValueError):
    """Raised when a DNS packet is malformed or truncated."""


def encode_name(name: str) -> bytes:
    """Encode a domain name into RFC 1035 labels (without compression)."""
    cleaned = name.strip().rstrip(".")
    if not cleaned:
        return b"\x00"
    out = bytearray()
    for label in cleaned.split("."):
        raw = label.encode("ascii")
        if not (1 <= len(raw) <= 63):
            raise DNSWireError(f"Invalid DNS label: {label!r}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def decode_name(packet: bytes, offset: int) -> Tuple[str, int]:
    """Decode a (possibly compressed) DNS name. Returns (name_lower, next_offset)."""
    labels: List[str] = []
    pos = offset
    next_offset = offset
    jumped = False
    jumps = 0

    while True:
        if pos >= len(packet):
            raise DNSWireError("Truncated DNS name")
        length = packet[pos]
        if length == 0:
            if not jumped:
                next_offset = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(packet):
                raise DNSWireError("Truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if ptr >= len(packet):
                raise DNSWireError("Out-of-range DNS compression pointer")
            if not jumped:
                next_offset = pos + 2
                jumped = True
            pos = ptr
            jumps += 1
            if jumps > 32:
                raise DNSWireError("DNS compression pointer loop")
        elif (length & 0xC0) == 0:
            pos += 1
            if pos + length > len(packet):
                raise DNSWireError("Truncated DNS label")
            try:
                labels.append(packet[pos : pos + length].decode("ascii"))
            except UnicodeDecodeError as exc:
                raise DNSWireError("Non-ASCII DNS label") from exc
            pos += length
        else:
            raise DNSWireError("Invalid DNS label prefix")

    return ".".join(labels).lower(), next_offset


def build_query(txid: int, domain: str, qtype: int) -> bytes:
    """Build a standard 1-question DNS query packet (RD=1)."""
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    question = encode_name(domain) + struct.pack("!HH", qtype, CLASS_IN)
    return header + question


def parse_query(packet: bytes) -> Dict[str, Any]:
    """Parse an incoming DNS query packet (ignores optional EDNS0 additional records)."""
    if len(packet) < 12:
        raise DNSWireError("DNS packet shorter than 12 bytes")
    txid, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if (flags >> 15) & 1:
        raise DNSWireError("Expected a DNS query (QR=0)")
    if qdcount < 1:
        raise DNSWireError("DNS query has no questions")

    qname, pos = decode_name(packet, 12)
    if pos + 4 > len(packet):
        raise DNSWireError("Truncated DNS question")
    qtype, qclass = struct.unpack("!HH", packet[pos : pos + 4])
    return {
        "txid": txid,
        "flags": flags,
        "opcode": (flags >> 11) & 0xF,
        "qname": qname,
        "qtype": qtype,
        "qclass": qclass,
    }


def build_response(
    txid: int,
    req_flags: int,
    qname: str,
    qtype: int,
    qclass: int,
    rcode: int,
    answers: List[Dict[str, Any]],
) -> bytes:
    """Build an authoritative RFC 1035 DNS response packet (uncompressed)."""
    rd = req_flags & 0x0100
    flags = 0x8400 | rd | (rcode & 0x000F)  # QR=1, AA=1
    header = struct.pack("!HHHHHH", txid & 0xFFFF, flags, 1, len(answers), 0, 0)
    question = encode_name(qname) + struct.pack("!HH", qtype, qclass)

    body = bytearray()
    for ans in answers:
        rr_type = ans["type"]
        ttl = int(ans["ttl"])
        if rr_type == TYPE_A:
            rdata = socket.inet_aton(ans["ip"])
        elif rr_type == TYPE_MX:
            rdata = struct.pack("!H", int(ans["preference"])) + encode_name(ans["exchange"])
        else:
            continue
        body.extend(encode_name(ans["name"]))
        body.extend(struct.pack("!HHIH", rr_type, CLASS_IN, ttl, len(rdata)))
        body.extend(rdata)

    return header + question + bytes(body)


def parse_response(packet: bytes) -> Dict[str, Any]:
    """Parse an RFC 1035 DNS response and return txid, rcode, and A/MX answers."""
    if len(packet) < 12:
        raise DNSWireError("DNS response shorter than 12 bytes")
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if not ((flags >> 15) & 1):
        raise DNSWireError("Expected a DNS response (QR=1)")

    pos = 12
    for _ in range(qdcount):
        _, pos = decode_name(packet, pos)
        if pos + 4 > len(packet):
            raise DNSWireError("Truncated question in DNS response")
        pos += 4

    answers: List[Dict[str, Any]] = []
    for _ in range(ancount):
        rr_name, pos = decode_name(packet, pos)
        if pos + 10 > len(packet):
            raise DNSWireError("Truncated RR header")
        rr_type, rr_class, ttl, rdlength = struct.unpack("!HHIH", packet[pos : pos + 10])
        pos += 10
        if pos + rdlength > len(packet):
            raise DNSWireError("Truncated RR RDATA")
        rdata_start = pos
        rdata = packet[pos : pos + rdlength]
        pos += rdlength

        if rr_class != CLASS_IN:
            continue
        if rr_type == TYPE_A and rdlength == 4:
            answers.append({
                "name": rr_name,
                "type": TYPE_A,
                "ttl": ttl,
                "ip": socket.inet_ntoa(rdata),
            })
        elif rr_type == TYPE_MX and rdlength >= 3:
            (pref,) = struct.unpack("!H", rdata[:2])
            exchange, _ = decode_name(packet, rdata_start + 2)
            answers.append({
                "name": rr_name,
                "type": TYPE_MX,
                "ttl": ttl,
                "preference": pref,
                "exchange": exchange,
            })

    return {"txid": txid, "rcode": flags & 0x000F, "answers": answers}
