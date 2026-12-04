"""
TCP message framing and raw attachment transfer helpers for MiniMail.

Frame format:
    [4-byte big-endian unsigned length (!I)] + [UTF-8 JSON object payload]
    Allowed payload size: 1 .. 1,048,576 bytes (1 MiB).

Attachment exception:
    Raw file bytes are streamed directly over the same TCP socket with no
    JSON wrapper and no length prefix, using the exact `size` announced earlier.
"""

import hashlib
import json
import os
import re
import socket
import struct
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_PORT = 2525
MAX_PAYLOAD = 1_048_576  # 1 MiB
CHUNK_SIZE = 64 * 1024   # 64 KiB
IO_TIMEOUT = 10.0        # seconds for incomplete frames / file transfers

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ProtocolError(Exception):
    """Raised when a received frame or JSON payload violates the protocol."""

    def __init__(self, message: str, fatal: bool = False):
        super().__init__(message)
        self.fatal = fatal


def recv_exact(sock: socket.socket, count: int) -> bytes:
    """Read exactly `count` bytes from `sock` (handles split TCP reads)."""
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("Connection closed by peer")
        data.extend(chunk)
    return bytes(data)


def recv_message(
    sock: socket.socket,
    wait_timeout: Optional[float] = None,
    frame_timeout: float = IO_TIMEOUT,
) -> Dict[str, Any]:
    """
    Read one length-prefixed JSON object from `sock`.

    - `wait_timeout`: how long to wait for the first byte of the next message
      (None = wait indefinitely while idle).
    - `frame_timeout`: max inactivity time once a frame has started arriving.
    """
    prev_timeout = sock.gettimeout()
    try:
        sock.settimeout(wait_timeout)
        first = sock.recv(1)
        if not first:
            raise ConnectionError("Connection closed by peer")

        sock.settimeout(frame_timeout)
        header = first + recv_exact(sock, 3)
        (length,) = struct.unpack("!I", header)
        if not (0 < length <= MAX_PAYLOAD):
            raise ProtocolError("Invalid frame length", fatal=True)

        payload = recv_exact(sock, length)
    finally:
        try:
            sock.settimeout(prev_timeout)
        except OSError:
            pass

    try:
        message = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"Invalid JSON: {exc}", fatal=False) from exc

    if not isinstance(message, dict):
        raise ProtocolError("Expected a JSON object", fatal=False)

    return message


def send_message(sock: socket.socket, message: Dict[str, Any]) -> None:
    """Encode `message` as UTF-8 JSON with 4-byte big-endian length prefix and send."""
    if not isinstance(message, dict):
        raise ValueError("Expected a JSON object")
    payload = json.dumps(
        message,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if not (0 < len(payload) <= MAX_PAYLOAD):
        raise ValueError("Invalid frame length")
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def file_metadata(path: str) -> Dict[str, Any]:
    """Return attachment descriptor {name, size, sha256} for a local file."""
    digest = hashlib.sha256()
    total = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return {
        "name": os.path.basename(path),
        "size": total,
        "sha256": digest.hexdigest(),
    }


def send_file(sock: socket.socket, path: str, expected_size: Optional[int] = None) -> None:
    """Stream raw bytes of `path` directly over `sock`."""
    sent = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            sock.sendall(chunk)
            sent += len(chunk)
    if expected_size is not None and sent != expected_size:
        raise IOError(f"File size changed while sending: expected {expected_size}, sent {sent}")


def recv_file(sock: socket.socket, size: int, dest_path: str) -> str:
    """Receive exactly `size` raw bytes into `dest_path` and return lowercase SHA-256 hex."""
    digest = hashlib.sha256()
    remaining = size
    with open(dest_path, "wb") as f:
        while remaining > 0:
            chunk = sock.recv(min(CHUNK_SIZE, remaining))
            if not chunk:
                raise ConnectionError("Connection closed during file transfer")
            f.write(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
    return digest.hexdigest()


def drain_bytes(sock: socket.socket, size: int) -> None:
    """Discard exactly `size` raw bytes so the next TCP JSON frame stays aligned."""
    remaining = size
    while remaining > 0:
        chunk = sock.recv(min(CHUNK_SIZE, remaining))
        if not chunk:
            raise ConnectionError("Connection closed while draining attachment")
        remaining -= len(chunk)


# ---------- Shared Validators ----------

def is_valid_uuid(value: Any) -> bool:
    return isinstance(value, str) and bool(UUID_RE.fullmatch(value))


def is_valid_username(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and "@" not in value
        and not any(ch.isspace() for ch in value)
    )


def parse_address(value: Any) -> Optional[Tuple[str, str]]:
    """Parse 'user@domain' into (user, domain.lower()), or None if invalid."""
    if not isinstance(value, str) or value.count("@") != 1:
        return None
    if any(ch.isspace() for ch in value):
        return None
    user, domain = value.split("@", 1)
    domain = domain.rstrip(".").lower()
    if not user or not domain:
        return None
    return user, domain


def validate_attachments(attachments: Any) -> Optional[str]:
    """Return an error string if `attachments` is malformed, otherwise None."""
    if not isinstance(attachments, list):
        return "Field 'attachments' must be a list"
    for idx, item in enumerate(attachments):
        if not isinstance(item, dict):
            return f"Attachment #{idx} must be an object"
        name = item.get("name")
        size = item.get("size")
        sha256 = item.get("sha256")
        if (
            not isinstance(name, str)
            or not name
            or name in (".", "..")
            or "/" in name
            or "\\" in name
            or "\x00" in name
        ):
            return f"Invalid attachment name at index {idx}"
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            return f"Invalid attachment size at index {idx}"
        if not isinstance(sha256, str) or not SHA256_RE.fullmatch(sha256):
            return f"Invalid attachment sha256 at index {idx}"
    return None


def mail_content_hash(
    sender: str,
    recipient: str,
    subject: str,
    body: str,
    attachments: List[Dict[str, Any]],
) -> str:
    """Deterministic SHA-256 fingerprint of a mail's canonical content (for 200/250 vs 409)."""
    canonical = {
        "from": sender,
        "to": recipient,
        "subject": subject,
        "body": body,
        "attachments": [
            {"name": a["name"], "size": a["size"], "sha256": a["sha256"]}
            for a in attachments
        ],
    }
    raw = json.dumps(
        canonical,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
