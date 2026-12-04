"""
Multi-threaded MiniMail Server (TCP port 2525).

Covers:
  - Part 1: Length-prefixed JSON framing, REGISTER/LOGIN/QUIT, SEND/LIST/FETCH/DELETE,
            SQLite persistence, multi-client concurrency.
  - Part 2: Cross-domain delivery via UDP DNS (MX -> A + TTL cache), HELLO/RELAY,
            immediate error return (no queue/retry), idempotency & 409 conflict detection.
  - Part 3: Attachment transfer on the same TCP socket (202 -> raw bytes -> SHA-256),
            safe draining on hash mismatch (451 + keep-alive), 10s timeout & cleanup.
"""

import logging
import os
import socket
import threading
from typing import Any, Dict, List, Optional, Tuple

from common.protocol import (
    DEFAULT_PORT,
    IO_TIMEOUT,
    ProtocolError,
    drain_bytes,
    is_valid_username,
    is_valid_uuid,
    parse_address,
    recv_file,
    recv_message,
    send_file,
    send_message,
    validate_attachments,
)
from mailserver.dns_client import DNSClient, DNSNotFoundError, DNSTemporaryError
from mailserver.storage import MailStorage, StorageError

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [mailserver] %(message)s",
)
log = logging.getLogger("mailserver")

STATE_INIT = "INIT"
STATE_AUTH = "AUTH"
STATE_SERVER = "SERVER"

KNOWN_COMMANDS = {
    "REGISTER", "LOGIN", "QUIT",
    "SEND", "LIST", "FETCH", "DELETE",
    "HELLO", "RELAY",
}


class MiniMailServer:
    def __init__(
        self,
        domain: str,
        host: str = "0.0.0.0",
        port: int = DEFAULT_PORT,
        data_dir: str = "/data",
        nameserver_ip: str = "10.0.0.10",
        nameserver_port: int = 53,
        relay_port: int = DEFAULT_PORT,
        relay_timeout: float = IO_TIMEOUT,
        transfer_timeout: float = IO_TIMEOUT,
    ):
        self.domain = domain.rstrip(".").lower()
        self.host = host
        self.port = port
        self.relay_port = relay_port
        self.relay_timeout = relay_timeout
        self.transfer_timeout = transfer_timeout

        self.storage = MailStorage(data_dir)
        self.dns_client = DNSClient(nameserver_ip, nameserver_port)

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._stop = threading.Event()

    def seed_accounts(self, accounts_spec: str) -> None:
        """Create initial accounts from 'user1:pass1,user2:pass2'."""
        for entry in (accounts_spec or "").split(","):
            entry = entry.strip()
            if ":" not in entry:
                continue
            user, password = entry.split(":", 1)
            user, password = user.strip(), password.strip()
            if is_valid_username(user) and password:
                if self.storage.register_user(user, password):
                    log.info("[%s] Seeded account '%s'", self.domain, user)

    def serve_forever(self) -> None:
        self._sock.bind((self.host, self.port))
        self._sock.listen(64)
        self._sock.settimeout(0.5)
        ip, port = self._sock.getsockname()
        log.info(
            "MailServer '%s' listening on %s:%d (DNS=%s:%d)",
            self.domain, ip, port,
            self.dns_client.nameserver_ip, self.dns_client.nameserver_port,
        )
        try:
            while not self._stop.is_set():
                try:
                    client_sock, addr = self._sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self._stop.is_set():
                        break
                    raise
                threading.Thread(
                    target=self._handle_connection,
                    args=(client_sock, addr),
                    daemon=True,
                ).start()
        finally:
            self._sock.close()
            self.storage.close()
            log.info("MailServer '%s' stopped.", self.domain)

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass

    # ---------- Helpers ----------

    @staticmethod
    def _reply(sock: socket.socket, cmd: str, code: int, **extra: Any) -> None:
        msg: Dict[str, Any] = {"type": cmd, "code": code}
        msg.update(extra)
        send_message(sock, msg)

    def _receive_attachments(
        self,
        sock: socket.socket,
        attachments: List[Dict[str, Any]],
        msg_id: str,
    ) -> Tuple[str, List[str], str]:
        """
        Receive raw bytes for every attachment in order with `self.transfer_timeout`.
        Returns (status, temp_paths, error_reason):
          - "ok"            : all files received & SHA-256 verified
          - "hash_mismatch" : all bytes consumed (frame aligned!), temp files deleted, keep conn open
          - "fatal"         : timeout or disconnect, temp files deleted, caller MUST close conn
        """
        temp_paths: List[str] = []
        hash_failed = False
        reason = ""
        prev_timeout = sock.gettimeout()

        try:
            sock.settimeout(self.transfer_timeout)
            for idx, att in enumerate(attachments):
                if hash_failed:
                    # Keep reading remaining attachment bytes so TCP stream stays aligned
                    drain_bytes(sock, att["size"])
                    continue

                tmp = self.storage.new_temp_path(f"_{idx}.tmp")
                temp_paths.append(tmp)
                actual_sha = recv_file(sock, att["size"], tmp)
                if actual_sha != att["sha256"]:
                    hash_failed = True
                    reason = f"SHA-256 mismatch for '{att['name']}'"
                    log.warning("[%s] msg_id=%s %s", self.domain, msg_id, reason)
                    self.storage.cleanup_files(temp_paths)
                    temp_paths.clear()
        except socket.timeout:
            self.storage.cleanup_files(temp_paths)
            log.error("[%s] msg_id=%s attachment receive timeout", self.domain, msg_id)
            return "fatal", [], "Attachment transfer timed out"
        except (ConnectionError, OSError) as exc:
            self.storage.cleanup_files(temp_paths)
            log.error("[%s] msg_id=%s connection lost during attachment receive: %s", self.domain, msg_id, exc)
            return "fatal", [], f"Connection lost: {exc}"
        finally:
            try:
                sock.settimeout(prev_timeout)
            except OSError:
                pass

        if hash_failed:
            self.storage.cleanup_files(temp_paths)
            return "hash_mismatch", [], reason
        return "ok", temp_paths, ""

    def _relay_to_remote(
        self,
        dest_ip: str,
        msg_id: str,
        sender: str,
        recipient: str,
        subject: str,
        body: str,
        attachments: List[Dict[str, Any]],
        temp_paths: List[str],
    ) -> Tuple[int, str]:
        """Connect to destination server (TCP 2525), send HELLO -> RELAY (+ files). No retries."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.relay_timeout)
            log.info("[%s] Relaying msg_id=%s to %s:%d (to=%s)", self.domain, msg_id, dest_ip, self.relay_port, recipient)
            sock.connect((dest_ip, self.relay_port))

            # 1. HELLO
            send_message(sock, {"type": "HELLO", "domain": self.domain})
            hello_resp = recv_message(sock, wait_timeout=self.relay_timeout, frame_timeout=self.relay_timeout)
            if hello_resp.get("type") != "HELLO" or hello_resp.get("code") != 200:
                code = hello_resp.get("code", 451)
                return (code if code in (451, 550, 409) else 451), hello_resp.get("message", "HELLO rejected")

            # 2. RELAY
            send_message(sock, {
                "type": "RELAY",
                "msg_id": msg_id,
                "from": sender,
                "to": recipient,
                "subject": subject,
                "body": body,
                "attachments": attachments,
            })
            resp = recv_message(sock, wait_timeout=self.relay_timeout, frame_timeout=self.relay_timeout)
            code = resp.get("code")

            if attachments:
                if code != 202:
                    mapped = code if code in (550, 409, 451) else 451
                    return mapped, resp.get("message", f"Remote rejected RELAY with code {code}")
                for att, path in zip(attachments, temp_paths):
                    send_file(sock, path, expected_size=att["size"])
                resp = recv_message(sock, wait_timeout=self.relay_timeout, frame_timeout=self.relay_timeout)
                code = resp.get("code")

            if code == 250:
                log.info("[%s] msg_id=%s delivered to %s", self.domain, msg_id, dest_ip)
                try:
                    send_message(sock, {"type": "QUIT"})
                except OSError:
                    pass
                return 200, "Delivered"

            mapped = code if code in (550, 409, 451) else 451
            return mapped, resp.get("message", f"Remote returned code {code}")
        except socket.timeout:
            log.error("[%s] msg_id=%s relay to %s timed out", self.domain, msg_id, dest_ip)
            return 451, f"Destination server {dest_ip} timed out"
        except (ConnectionError, OSError, ProtocolError) as exc:
            log.error("[%s] msg_id=%s relay to %s failed: %s", self.domain, msg_id, dest_ip, exc)
            return 451, f"Destination server communication failed: {exc}"
        finally:
            try:
                sock.close()
            except OSError:
                pass

    # ---------- Per-Connection Loop ----------

    def _handle_connection(self, sock: socket.socket, addr: Tuple[str, int]) -> None:
        state = STATE_INIT
        session_user: Optional[str] = None
        peer_domain: Optional[str] = None
        log.info("[%s] Connected: %s:%d", self.domain, addr[0], addr[1])

        try:
            while not self._stop.is_set():
                try:
                    req = recv_message(sock, wait_timeout=None, frame_timeout=self.transfer_timeout)
                except ConnectionError:
                    break
                except socket.timeout:
                    log.warning("[%s] Incomplete frame timeout from %s:%d", self.domain, addr[0], addr[1])
                    break
                except ProtocolError as exc:
                    log.warning("[%s] ProtocolError from %s:%d: %s", self.domain, addr[0], addr[1], exc)
                    try:
                        self._reply(sock, "ERROR", 400, message=str(exc))
                    except OSError:
                        pass
                    if exc.fatal:
                        break
                    continue

                cmd = req.get("type")
                if not isinstance(cmd, str) or cmd not in KNOWN_COMMANDS:
                    self._reply(sock, "ERROR", 400, message="Unknown or invalid command")
                    continue

                if cmd == "QUIT":
                    self._reply(sock, "QUIT", 200)
                    break

                # Enforce connection state machine
                if state == STATE_INIT and cmd not in ("REGISTER", "LOGIN", "HELLO"):
                    self._reply(sock, cmd, 403, message="LOGIN or HELLO required")
                    continue
                if state == STATE_AUTH and cmd not in ("SEND", "LIST", "FETCH", "DELETE"):
                    self._reply(sock, cmd, 403, message="Command not allowed after LOGIN")
                    continue
                if state == STATE_SERVER and cmd != "RELAY":
                    self._reply(sock, cmd, 403, message="Only RELAY and QUIT allowed after HELLO")
                    continue

                # Dispatch
                if cmd == "REGISTER":
                    self._cmd_register(sock, req)
                elif cmd == "LOGIN":
                    user = self._cmd_login(sock, req)
                    if user is not None:
                        state, session_user = STATE_AUTH, user
                elif cmd == "HELLO":
                    dom = self._cmd_hello(sock, req)
                    if dom is not None:
                        state, peer_domain = STATE_SERVER, dom
                elif cmd == "LIST":
                    self._reply(sock, "LIST", 200, messages=self.storage.list_mails(session_user))  # type: ignore[arg-type]
                elif cmd == "FETCH":
                    if not self._cmd_fetch(sock, session_user, req):  # type: ignore[arg-type]
                        break
                elif cmd == "DELETE":
                    self._cmd_delete(sock, session_user, req)  # type: ignore[arg-type]
                elif cmd == "SEND":
                    if not self._cmd_send(sock, session_user, req):  # type: ignore[arg-type]
                        break
                elif cmd == "RELAY":
                    if not self._cmd_relay(sock, peer_domain, req):  # type: ignore[arg-type]
                        break
        except (ConnectionError, OSError) as exc:
            log.info("[%s] Connection %s:%d closed: %s", self.domain, addr[0], addr[1], exc)
        except Exception:
            log.exception("[%s] Unhandled error on connection %s:%d", self.domain, addr[0], addr[1])
        finally:
            try:
                sock.close()
            except OSError:
                pass
            log.info("[%s] Disconnected: %s:%d", self.domain, addr[0], addr[1])

    # ---------- Command Handlers ----------

    def _cmd_register(self, sock: socket.socket, req: Dict[str, Any]) -> None:
        user, password = req.get("user"), req.get("password")
        if not is_valid_username(user) or not isinstance(password, str) or not password:
            self._reply(sock, "REGISTER", 400, message="Invalid user or empty password")
            return
        if self.storage.register_user(user, password):
            log.info("[%s] REGISTER ok: %s", self.domain, user)
            self._reply(sock, "REGISTER", 200)
        else:
            self._reply(sock, "REGISTER", 409, message="User already exists")

    def _cmd_login(self, sock: socket.socket, req: Dict[str, Any]) -> Optional[str]:
        user, password = req.get("user"), req.get("password")
        if not isinstance(user, str) or not isinstance(password, str):
            self._reply(sock, "LOGIN", 400, message="Missing user or password")
            return None
        if user and password and self.storage.verify_user(user, password):
            log.info("[%s] LOGIN ok: %s", self.domain, user)
            self._reply(sock, "LOGIN", 200)
            return user
        self._reply(sock, "LOGIN", 401, message="Invalid credentials")
        return None

    def _cmd_hello(self, sock: socket.socket, req: Dict[str, Any]) -> Optional[str]:
        dom = req.get("domain")
        if not isinstance(dom, str) or not dom.strip() or "@" in dom or any(c.isspace() for c in dom):
            self._reply(sock, "HELLO", 400, message="Invalid domain")
            return None
        norm = dom.rstrip(".").lower()
        log.info("[%s] HELLO from %s", self.domain, norm)
        self._reply(sock, "HELLO", 200)
        return norm

    def _cmd_fetch(self, sock: socket.socket, user: str, req: Dict[str, Any]) -> bool:
        msg_id = req.get("msg_id")
        if not is_valid_uuid(msg_id):
            self._reply(sock, "FETCH", 400, message="Invalid msg_id (UUID required)")
            return True

        try:
            result = self.storage.fetch_mail(user, msg_id)
        except StorageError as exc:
            self._reply(sock, "FETCH", 451, message=str(exc))
            return True

        if result is None:
            self._reply(sock, "FETCH", 404, message="Mail not found")
            return True

        mail, paths = result
        self._reply(sock, "FETCH", 200, mail=mail)
        if paths:
            prev_timeout = sock.gettimeout()
            try:
                sock.settimeout(self.transfer_timeout)
                for att, path in zip(mail["attachments"], paths):
                    send_file(sock, path, expected_size=att["size"])
            except (socket.timeout, ConnectionError, OSError) as exc:
                log.error("[%s] FETCH attachment send failed msg_id=%s: %s", self.domain, msg_id, exc)
                return False
            finally:
                try:
                    sock.settimeout(prev_timeout)
                except OSError:
                    pass
        return True

    def _cmd_delete(self, sock: socket.socket, user: str, req: Dict[str, Any]) -> None:
        msg_id = req.get("msg_id")
        if not is_valid_uuid(msg_id):
            self._reply(sock, "DELETE", 400, message="Invalid msg_id (UUID required)")
            return
        if self.storage.delete_mail(user, msg_id):
            log.info("[%s] DELETE ok: user=%s msg_id=%s", self.domain, user, msg_id)
            self._reply(sock, "DELETE", 200)
        else:
            self._reply(sock, "DELETE", 404, message="Mail not found")

    def _validate_mail(self, req: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        msg_id = req.get("msg_id")
        to_parsed = parse_address(req.get("to"))
        subject = req.get("subject")
        body = req.get("body")
        attachments = req.get("attachments")

        if not is_valid_uuid(msg_id):
            return None, "Invalid or missing 'msg_id' (UUID required)"
        if to_parsed is None:
            return None, "Invalid or missing 'to' address"
        if not isinstance(subject, str):
            return None, "Field 'subject' must be a string"
        if not isinstance(body, str):
            return None, "Field 'body' must be a string"
        att_err = validate_attachments(attachments)
        if att_err is not None:
            return None, att_err

        to_user, to_domain = to_parsed
        clean_atts = [
            {"name": a["name"], "size": a["size"], "sha256": a["sha256"]}
            for a in attachments
        ]
        return {
            "msg_id": msg_id,
            "to": f"{to_user}@{to_domain}",
            "to_user": to_user,
            "to_domain": to_domain,
            "subject": subject,
            "body": body,
            "attachments": clean_atts,
        }, None

    def _cmd_send(self, sock: socket.socket, user: str, req: Dict[str, Any]) -> bool:
        mail, err = self._validate_mail(req)
        if err is not None or mail is None:
            extra = {"msg_id": req["msg_id"]} if isinstance(req.get("msg_id"), str) else {}
            self._reply(sock, "SEND", 400, message=err or "Invalid SEND", **extra)
            return True

        msg_id = mail["msg_id"]
        sender = f"{user}@{self.domain}"
        attachments = mail["attachments"]

        # Local domain delivery
        if mail["to_domain"] == self.domain:
            if not self.storage.user_exists(mail["to_user"]):
                self._reply(sock, "SEND", 550, msg_id=msg_id, message="Recipient not found")
                return True

            temp_paths: List[str] = []
            if attachments:
                self._reply(sock, "SEND", 202, msg_id=msg_id)
                status, temp_paths, reason = self._receive_attachments(sock, attachments, msg_id)
                if status == "fatal":
                    return False
                if status == "hash_mismatch":
                    self._reply(sock, "SEND", 451, msg_id=msg_id, message=reason)
                    return True

            try:
                outcome = self.storage.deliver_mail(
                    msg_id, mail["to_user"], sender, mail["to"],
                    mail["subject"], mail["body"], attachments, temp_paths,
                )
            except StorageError as exc:
                self._reply(sock, "SEND", 451, msg_id=msg_id, message=str(exc))
                return True

            if outcome in ("stored", "duplicate"):
                log.info("[%s] SEND local msg_id=%s (%s)", self.domain, msg_id, outcome)
                self._reply(sock, "SEND", 200, msg_id=msg_id)
            else:
                self._reply(sock, "SEND", 409, msg_id=msg_id, message="Duplicate msg_id with different content")
            return True

        # Remote domain delivery (DNS MX -> A, then HELLO + RELAY)
        try:
            dest_ip = self.dns_client.resolve_mail_server(mail["to_domain"])
        except DNSNotFoundError as exc:
            self._reply(sock, "SEND", 550, msg_id=msg_id, message=str(exc))
            return True
        except DNSTemporaryError as exc:
            self._reply(sock, "SEND", 451, msg_id=msg_id, message=str(exc))
            return True

        temp_paths = []
        try:
            if attachments:
                self._reply(sock, "SEND", 202, msg_id=msg_id)
                status, temp_paths, reason = self._receive_attachments(sock, attachments, msg_id)
                if status == "fatal":
                    return False
                if status == "hash_mismatch":
                    self._reply(sock, "SEND", 451, msg_id=msg_id, message=reason)
                    return True

            code, reason = self._relay_to_remote(
                dest_ip, msg_id, sender, mail["to"],
                mail["subject"], mail["body"], attachments, temp_paths,
            )
            self.storage.cleanup_files(temp_paths)
            temp_paths = []
            if code == 200:
                self._reply(sock, "SEND", 200, msg_id=msg_id)
            else:
                self._reply(sock, "SEND", code, msg_id=msg_id, message=reason)
            return True
        finally:
            self.storage.cleanup_files(temp_paths)

    def _cmd_relay(self, sock: socket.socket, peer_domain: str, req: Dict[str, Any]) -> bool:
        from_parsed = parse_address(req.get("from"))
        mail, err = self._validate_mail(req)
        if from_parsed is None:
            err = "Invalid or missing 'from' address"

        if err is not None or mail is None or from_parsed is None:
            extra = {"msg_id": req["msg_id"]} if isinstance(req.get("msg_id"), str) else {}
            self._reply(sock, "RELAY", 400, message=err or "Invalid RELAY", **extra)
            return True

        from_user, from_domain = from_parsed
        sender = f"{from_user}@{from_domain}"
        msg_id = mail["msg_id"]
        attachments = mail["attachments"]

        if from_domain != peer_domain:
            self._reply(sock, "RELAY", 403, msg_id=msg_id, message="Sender domain does not match HELLO")
            return True

        if mail["to_domain"] != self.domain or not self.storage.user_exists(mail["to_user"]):
            self._reply(sock, "RELAY", 550, msg_id=msg_id, message="Recipient not found")
            return True

        temp_paths: List[str] = []
        if attachments:
            self._reply(sock, "RELAY", 202, msg_id=msg_id)
            status, temp_paths, reason = self._receive_attachments(sock, attachments, msg_id)
            if status == "fatal":
                return False
            if status == "hash_mismatch":
                self._reply(sock, "RELAY", 451, msg_id=msg_id, message=reason)
                return True

        try:
            outcome = self.storage.deliver_mail(
                msg_id, mail["to_user"], sender, mail["to"],
                mail["subject"], mail["body"], attachments, temp_paths,
            )
        except StorageError as exc:
            self._reply(sock, "RELAY", 451, msg_id=msg_id, message=str(exc))
            return True

        if outcome in ("stored", "duplicate"):
            log.info("[%s] RELAY msg_id=%s (%s)", self.domain, msg_id, outcome)
            self._reply(sock, "RELAY", 250, msg_id=msg_id)
        else:
            self._reply(sock, "RELAY", 409, msg_id=msg_id, message="Duplicate msg_id with different content")
        return True


def main() -> None:
    server = MiniMailServer(
        domain=os.environ.get("DOMAIN", "a.test"),
        host=os.environ.get("HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", str(DEFAULT_PORT))),
        data_dir=os.environ.get("DATA_DIR", "/data"),
        nameserver_ip=os.environ.get("NAME_SERVER", "10.0.0.10"),
        nameserver_port=int(os.environ.get("NAME_SERVER_PORT", "53")),
        relay_port=int(os.environ.get("RELAY_PORT", str(DEFAULT_PORT))),
    )
    server.seed_accounts(os.environ.get("ACCOUNTS", ""))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.stop()


if __name__ == "__main__":
    main()
