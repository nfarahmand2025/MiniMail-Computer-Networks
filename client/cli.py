"""
MiniMail Command-Line Client (interactive shell + reusable MiniMailClient class).

Highlights:
  - Supports REGISTER, LOGIN, SEND (with attachments), LIST, FETCH, DELETE, QUIT.
  - Uses 60s wait timeout so 1 MiB transfers under 1% packet loss complete cleanly,
    while incomplete frames/files still enforce the 10s inactivity timeout.
  - Automatically reuses the exact same `msg_id` if a mail fails with 451 (or lost
    connection) and is resent either via `retry` or by sending the same content again.
  - Downloads fetched attachments to temporary files first and deletes them on hash error.
"""

import argparse
import json
import os
import re
import shlex
import socket
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from common.protocol import (
    DEFAULT_PORT,
    IO_TIMEOUT,
    file_metadata,
    recv_file,
    recv_message,
    send_file,
    send_message,
)


class MiniMailClient:
    def __init__(self, host: str, port: int = DEFAULT_PORT, wait_timeout: float = 60.0):
        self.host = host
        self.port = port
        self.wait_timeout = wait_timeout
        self.sock: Optional[socket.socket] = None
        self.logged_in_user: Optional[str] = None
        self.last_failed_send: Optional[Dict[str, Any]] = None
        self._failed_ids: Dict[str, str] = {}

    def connect(self) -> None:
        self.close()
        self.sock = socket.create_connection((self.host, self.port), timeout=IO_TIMEOUT)

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        self.logged_in_user = None

    def _sock(self) -> socket.socket:
        if self.sock is None:
            self.connect()
        assert self.sock is not None
        return self.sock

    def request(self, payload: Dict[str, Any], wait_timeout: Optional[float] = None) -> Dict[str, Any]:
        sock = self._sock()
        timeout = self.wait_timeout if wait_timeout is None else wait_timeout
        try:
            send_message(sock, payload)
            return recv_message(sock, wait_timeout=timeout, frame_timeout=IO_TIMEOUT)
        except (socket.timeout, ConnectionError, OSError):
            self.close()
            raise

    def register(self, user: str, password: str) -> Dict[str, Any]:
        return self.request({"type": "REGISTER", "user": user, "password": password})

    def login(self, user: str, password: str) -> Dict[str, Any]:
        resp = self.request({"type": "LOGIN", "user": user, "password": password})
        if resp.get("code") == 200:
            self.logged_in_user = user
        return resp

    def list_inbox(self) -> Dict[str, Any]:
        return self.request({"type": "LIST"})

    def delete_mail(self, msg_id: str) -> Dict[str, Any]:
        return self.request({"type": "DELETE", "msg_id": msg_id})

    def quit(self) -> Dict[str, Any]:
        try:
            return self.request({"type": "QUIT"}, wait_timeout=IO_TIMEOUT)
        finally:
            self.close()

    def send_mail(
        self,
        to: str,
        subject: str,
        body: str,
        attachment_paths: Optional[List[str]] = None,
        msg_id: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], float]:
        """Send an email (with optional attachments). Returns (response_dict, duration_seconds)."""
        sock = self._sock()
        paths = list(attachment_paths or [])
        att_metas = [file_metadata(p) for p in paths]
        content_key = json.dumps([to, subject, body, att_metas], ensure_ascii=False)
        msg_id = msg_id or self._failed_ids.get(content_key) or str(uuid.uuid4())

        req = {
            "type": "SEND",
            "msg_id": msg_id,
            "to": to,
            "subject": subject,
            "body": body,
            "attachments": att_metas,
        }

        start = time.perf_counter()
        try:
            send_message(sock, req)
            resp = recv_message(sock, wait_timeout=self.wait_timeout, frame_timeout=IO_TIMEOUT)
            if att_metas and resp.get("code") == 202:
                prev = sock.gettimeout()
                try:
                    sock.settimeout(self.wait_timeout)
                    for path, meta in zip(paths, att_metas):
                        send_file(sock, path, expected_size=meta["size"])
                finally:
                    sock.settimeout(prev)
                resp = recv_message(sock, wait_timeout=self.wait_timeout, frame_timeout=IO_TIMEOUT)
        except (socket.timeout, ConnectionError, OSError):
            self.close()
            self._remember_failed(content_key, msg_id, to, subject, body, paths)
            raise

        duration = time.perf_counter() - start
        if resp.get("code") == 451:
            self._remember_failed(content_key, msg_id, to, subject, body, paths)
        else:
            self._failed_ids.pop(content_key, None)
            if resp.get("code") == 200:
                self.last_failed_send = None
        return resp, duration

    def _remember_failed(
        self, key: str, msg_id: str, to: str, subject: str, body: str, paths: List[str]
    ) -> None:
        self._failed_ids[key] = msg_id
        self.last_failed_send = {
            "msg_id": msg_id, "to": to, "subject": subject, "body": body, "paths": paths,
        }

    def retry_last_send(self) -> Tuple[Dict[str, Any], float]:
        if not self.last_failed_send:
            raise RuntimeError("No previous failed mail to retry")
        info = self.last_failed_send
        return self.send_mail(
            info["to"], info["subject"], info["body"], info["paths"], msg_id=info["msg_id"]
        )

    def fetch_mail(
        self,
        msg_id: str,
        download_dir: str = "./downloads",
    ) -> Tuple[Dict[str, Any], List[str]]:
        """Fetch mail and save verified attachments into `download_dir`."""
        sock = self._sock()
        saved: List[str] = []
        temps: List[str] = []
        try:
            send_message(sock, {"type": "FETCH", "msg_id": msg_id})
            resp = recv_message(sock, wait_timeout=self.wait_timeout, frame_timeout=IO_TIMEOUT)
            if resp.get("code") != 200:
                return resp, []

            attachments = resp.get("mail", {}).get("attachments", [])
            if attachments:
                os.makedirs(download_dir, exist_ok=True)
                prev = sock.gettimeout()
                try:
                    sock.settimeout(IO_TIMEOUT)
                    for idx, att in enumerate(attachments):
                        tmp = os.path.join(download_dir, f".part-{uuid.uuid4().hex}")
                        temps.append(tmp)
                        actual_sha = recv_file(sock, att["size"], tmp)
                        if actual_sha != att["sha256"]:
                            raise ValueError(f"Attachment '{att['name']}' SHA-256 mismatch")
                        safe = re.sub(r'[<>:"/\\|?*]', "_", os.path.basename(att["name"]))
                        final = os.path.join(download_dir, f"{msg_id}_{idx}_{safe}")
                        os.replace(tmp, final)
                        saved.append(final)
                finally:
                    try:
                        sock.settimeout(prev)
                    except OSError:
                        pass
            return resp, saved
        except (socket.timeout, ConnectionError, OSError):
            for p in temps:
                if os.path.exists(p):
                    os.remove(p)
            self.close()
            raise
        except Exception:
            for p in temps:
                if os.path.exists(p):
                    os.remove(p)
            raise


HELP = """Commands:
  register <user> <password>
  login <user> <password>
  send <to> "<subject>" "<body>" [file1 file2 ...]
  retry                         (resend last 451/failed mail with same msg_id)
  list
  fetch <number_or_uuid> [download_dir]
  delete <number_or_uuid>
  reconnect                     (open a fresh TCP connection)
  quit
  help"""


def run_shell(host: str, port: int) -> None:
    client = MiniMailClient(host, port)
    client.connect()
    listed_ids: List[str] = []
    print(f"Connected to {host}:{port}. Type 'help' for commands.")

    def resolve_id(arg: str) -> str:
        if arg.isdigit():
            idx = int(arg) - 1
            if 0 <= idx < len(listed_ids):
                return listed_ids[idx]
        return arg

    while True:
        user_label = client.logged_in_user or "anonymous"
        try:
            line = input(f"minimail({user_label})> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            try:
                if client.sock is not None:
                    client.quit()
            except Exception:
                pass
            break

        if not line:
            continue
        try:
            parts = shlex.split(line)
        except ValueError as exc:
            print(f"Parse error: {exc}")
            continue

        cmd, args = parts[0].lower(), parts[1:]
        try:
            if cmd == "help":
                print(HELP)
            elif cmd == "reconnect":
                client.connect()
                print(f"Reconnected to {host}:{port}. Please login again.")
            elif cmd == "register" and len(args) == 2:
                print(client.register(args[0], args[1]))
            elif cmd == "login" and len(args) == 2:
                print(client.login(args[0], args[1]))
            elif cmd == "list" and not args:
                resp = client.list_inbox()
                if resp.get("code") == 200:
                    msgs = resp["messages"]
                    listed_ids = [m["msg_id"] for m in msgs]
                    if not msgs:
                        print("(Inbox is empty)")
                    for i, m in enumerate(msgs, start=1):
                        tag = "READ" if m["read"] else "UNREAD"
                        print(f"{i}. [{tag}] {m['msg_id']} | From: {m['from']} | Subject: {m['subject']}")
                else:
                    print(resp)
            elif cmd == "send" and len(args) >= 3:
                resp, dur = client.send_mail(args[0], args[1], args[2], args[3:])
                print(f"{resp} ({dur:.3f}s)")
            elif cmd == "retry" and not args:
                resp, dur = client.retry_last_send()
                print(f"{resp} ({dur:.3f}s)")
            elif cmd == "fetch" and len(args) in (1, 2):
                mid = resolve_id(args[0])
                dl = args[1] if len(args) == 2 else "./downloads"
                resp, files = client.fetch_mail(mid, dl)
                if resp.get("code") == 200:
                    m = resp["mail"]
                    print(f"ID:      {m['msg_id']}\nFrom:    {m['from']}\nTo:      {m['to']}")
                    print(f"Subject: {m['subject']}\nRead:    {m['read']}\n\n{m['body']}")
                    for p in files:
                        print(f"Saved attachment: {p}")
                else:
                    print(resp)
            elif cmd == "delete" and len(args) == 1:
                print(client.delete_mail(resolve_id(args[0])))
            elif cmd == "quit":
                print(client.quit())
                break
            else:
                print("Invalid command. Type 'help'.")
        except Exception as exc:
            print(f"Error: {exc}")


def main() -> None:
    parser = argparse.ArgumentParser(description="MiniMail CLI Client")
    parser.add_argument("--host", default=os.environ.get("MAIL_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MAIL_PORT", str(DEFAULT_PORT))))
    args = parser.parse_args()
    run_shell(args.host, args.port)


if __name__ == "__main__":
    main()
