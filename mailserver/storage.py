"""
Persistent SQLite + filesystem storage for MiniMail.

Tables:
  - users        : username + 16-byte random salt + PBKDF2-HMAC-SHA256 hash
  - mails        : user mailboxes (deleted permanently on DELETE)
  - delivery_log : permanent record of (msg_id -> content_hash), kept even after DELETE
                   so duplicate deliveries stay idempotent (200/250) and modified ones return 409.
"""

import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from common.protocol import mail_content_hash

PBKDF2_ITERATIONS = 100_000


class StorageError(Exception):
    """Raised when SQLite or filesystem storage fails."""


class MailStorage:
    def __init__(self, data_dir: str):
        self.data_dir = os.path.abspath(data_dir)
        self.attachments_dir = os.path.join(self.data_dir, "attachments")
        self.tmp_dir = os.path.join(self.data_dir, "tmp")

        os.makedirs(self.attachments_dir, exist_ok=True)
        # Clean leftover temporary files from any prior unexpected shutdown
        shutil.rmtree(self.tmp_dir, ignore_errors=True)
        os.makedirs(self.tmp_dir, exist_ok=True)

        self.db_path = os.path.join(self.data_dir, "minimail.db")
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.executescript("""
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mails (
                    msg_id TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    attachments_json TEXT NOT NULL,
                    is_read INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_mails_owner ON mails(owner);
                CREATE TABLE IF NOT EXISTS delivery_log (
                    msg_id TEXT PRIMARY KEY,
                    content_hash TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
            """)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---------- Accounts ----------

    def register_user(self, username: str, password: str) -> bool:
        """Create account with salted PBKDF2-HMAC-SHA256 hash. Returns False if duplicate."""
        salt = os.urandom(16)
        pw_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO users(username, salt, password_hash, created_at) VALUES (?, ?, ?, ?)",
                    (username, salt, pw_hash, time.time()),
                )
                self._conn.commit()
                return True
            except sqlite3.IntegrityError:
                self._conn.rollback()
                return False

    def verify_user(self, username: str, password: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT salt, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if row is None:
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), row["salt"], PBKDF2_ITERATIONS
        )
        return hmac.compare_digest(candidate, row["password_hash"])

    def user_exists(self, username: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM users WHERE username = ?", (username,)
            ).fetchone()
        return row is not None

    # ---------- Attachment Paths ----------

    def new_temp_path(self, suffix: str = ".tmp") -> str:
        return os.path.join(self.tmp_dir, f"{uuid.uuid4().hex}{suffix}")

    def _attachment_dir(self, msg_id: str) -> str:
        key = hashlib.sha256(msg_id.lower().encode("utf-8")).hexdigest()
        return os.path.join(self.attachments_dir, key)

    def attachment_paths(self, msg_id: str, count: int) -> List[str]:
        base = self._attachment_dir(msg_id)
        return [os.path.join(base, f"{i}.bin") for i in range(count)]

    @staticmethod
    def cleanup_files(paths: List[str]) -> None:
        for path in paths:
            try:
                if path and os.path.exists(path):
                    os.remove(path)
            except OSError:
                pass

    # ---------- Mail Delivery & Mailbox ----------

    def deliver_mail(
        self,
        msg_id: str,
        owner: str,
        sender: str,
        recipient: str,
        subject: str,
        body: str,
        attachments: List[Dict[str, Any]],
        temp_paths: List[str],
    ) -> str:
        """
        Store a mail atomically. Returns:
          - "stored"    : saved to mailbox and delivery_log
          - "duplicate" : msg_id already delivered with identical content (idempotent)
          - "conflict"  : msg_id already delivered with different content (409)
        """
        norm_id = msg_id.lower()
        content_hash = mail_content_hash(sender, recipient, subject, body, attachments)
        att_meta = [
            {"name": a["name"], "size": a["size"], "sha256": a["sha256"]}
            for a in attachments
        ]
        att_json = json.dumps(att_meta, ensure_ascii=False, separators=(",", ":"))
        now = time.time()
        moved_dir: Optional[str] = None

        with self._lock:
            existing = self._conn.execute(
                "SELECT content_hash FROM delivery_log WHERE msg_id = ?",
                (norm_id,),
            ).fetchone()
            if existing is not None:
                self.cleanup_files(temp_paths)
                return "duplicate" if existing["content_hash"] == content_hash else "conflict"

            try:
                if temp_paths:
                    dest_dir = self._attachment_dir(norm_id)
                    os.makedirs(dest_dir, exist_ok=True)
                    moved_dir = dest_dir
                    for idx, src in enumerate(temp_paths):
                        os.replace(src, os.path.join(dest_dir, f"{idx}.bin"))

                self._conn.execute(
                    """
                    INSERT INTO mails(
                        msg_id, owner, sender, recipient, subject, body,
                        attachments_json, is_read, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (norm_id, owner, sender, recipient, subject, body, att_json, now),
                )
                self._conn.execute(
                    "INSERT INTO delivery_log(msg_id, content_hash, created_at) VALUES (?, ?, ?)",
                    (norm_id, content_hash, now),
                )
                self._conn.commit()
                return "stored"
            except Exception as exc:
                self._conn.rollback()
                self.cleanup_files(temp_paths)
                if moved_dir and os.path.exists(moved_dir):
                    shutil.rmtree(moved_dir, ignore_errors=True)
                raise StorageError(f"Failed to store mail {msg_id}: {exc}") from exc

    def list_mails(self, owner: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT msg_id, sender, recipient, subject, is_read
                FROM mails
                WHERE owner = ?
                ORDER BY created_at ASC
                """,
                (owner,),
            ).fetchall()
        return [
            {
                "msg_id": r["msg_id"],
                "from": r["sender"],
                "to": r["recipient"],
                "subject": r["subject"],
                "read": bool(r["is_read"]),
            }
            for r in rows
        ]

    def fetch_mail(self, owner: str, msg_id: str) -> Optional[Tuple[Dict[str, Any], List[str]]]:
        norm_id = msg_id.lower()
        with self._lock:
            row = self._conn.execute(
                """
                SELECT msg_id, sender, recipient, subject, body, attachments_json, is_read
                FROM mails
                WHERE msg_id = ? AND owner = ?
                """,
                (norm_id, owner),
            ).fetchone()
            if row is None:
                return None

            attachments = json.loads(row["attachments_json"])
            paths = self.attachment_paths(norm_id, len(attachments))
            for p in paths:
                if not os.path.exists(p):
                    raise StorageError(f"Missing attachment file for msg_id={msg_id}")

            if not row["is_read"]:
                self._conn.execute(
                    "UPDATE mails SET is_read = 1 WHERE msg_id = ? AND owner = ?",
                    (norm_id, owner),
                )
                self._conn.commit()

        mail = {
            "msg_id": row["msg_id"],
            "from": row["sender"],
            "to": row["recipient"],
            "subject": row["subject"],
            "body": row["body"],
            "attachments": attachments,
            "read": True,
        }
        return mail, paths

    def delete_mail(self, owner: str, msg_id: str) -> bool:
        """Delete mail from mailbox and remove attachment files; keep delivery_log intact."""
        norm_id = msg_id.lower()
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM mails WHERE msg_id = ? AND owner = ?",
                (norm_id, owner),
            )
            self._conn.commit()
            deleted = cur.rowcount > 0

        if deleted:
            shutil.rmtree(self._attachment_dir(norm_id), ignore_errors=True)
        return deleted
