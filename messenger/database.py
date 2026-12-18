"""SQLite data component (HLA component 9).

This component is deliberately treated as untrusted. It performs persistence only;
row authenticity is checked by the trusted access guard using a key it does not have.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


class DatabaseDomain:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path, timeout=15)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys=ON")
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=FULL")
        self._create_schema()

    def _create_schema(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin','user')),
                status TEXT NOT NULL CHECK(status IN ('active','blocked')),
                public_key TEXT NOT NULL,
                profile_cipher TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                record_mac TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS chats (
                chat_id TEXT PRIMARY KEY,
                chat_type TEXT NOT NULL CHECK(chat_type IN ('personal','group')),
                title TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                record_mac TEXT NOT NULL,
                FOREIGN KEY(created_by) REFERENCES users(user_id)
            );

            CREATE TABLE IF NOT EXISTS chat_members (
                chat_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                joined_at TEXT NOT NULL,
                record_mac TEXT NOT NULL,
                PRIMARY KEY(chat_id, user_id),
                FOREIGN KEY(chat_id) REFERENCES chats(chat_id),
                FOREIGN KEY(user_id) REFERENCES users(user_id)
            );

            CREATE TABLE IF NOT EXISTS messages (
                message_id TEXT PRIMARY KEY,
                chat_id TEXT NOT NULL,
                sender_id TEXT NOT NULL,
                kind TEXT NOT NULL CHECK(kind IN ('text','photo','video','voice')),
                created_at TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                signature TEXT NOT NULL,
                storage_ref TEXT NOT NULL DEFAULT '',
                FOREIGN KEY(chat_id) REFERENCES chats(chat_id),
                FOREIGN KEY(sender_id) REFERENCES users(user_id)
            );
            CREATE INDEX IF NOT EXISTS idx_messages_chat_time
                ON messages(chat_id, created_at, message_id);

            CREATE TABLE IF NOT EXISTS attachments (
                attachment_id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL UNIQUE,
                original_name TEXT NOT NULL,
                media_type TEXT NOT NULL,
                encrypted_path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                sha256_ciphertext TEXT NOT NULL,
                FOREIGN KEY(message_id) REFERENCES messages(message_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS read_receipts (
                chat_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                last_read_message_id TEXT NOT NULL DEFAULT '',
                last_read_at TEXT NOT NULL DEFAULT '',
                record_mac TEXT NOT NULL,
                PRIMARY KEY(chat_id, user_id),
                FOREIGN KEY(chat_id) REFERENCES chats(chat_id),
                FOREIGN KEY(user_id) REFERENCES users(user_id)
            );
            """
        )
        self.connection.commit()

    @staticmethod
    def _dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
        return dict(row) if row is not None else None

    def handle(self, operation: str, data: dict[str, Any]) -> Any:
        if operation == "count_users":
            return int(self.connection.execute("SELECT COUNT(*) FROM users").fetchone()[0])

        if operation == "insert_user":
            fields = (
                "user_id", "username", "password_salt", "password_hash", "role", "status",
                "public_key", "profile_cipher", "created_at", "record_mac",
            )
            self.connection.execute(
                f"INSERT INTO users ({','.join(fields)}) VALUES ({','.join('?' for _ in fields)})",
                tuple(data[k] for k in fields),
            )
            self.connection.commit()
            return True

        if operation == "get_user_by_username":
            row = self.connection.execute(
                "SELECT * FROM users WHERE username=? COLLATE NOCASE", (data["username"],)
            ).fetchone()
            return self._dict(row)

        if operation == "get_user_by_id":
            row = self.connection.execute("SELECT * FROM users WHERE user_id=?", (data["user_id"],)).fetchone()
            return self._dict(row)

        if operation == "list_users":
            rows = self.connection.execute(
                "SELECT user_id,username,role,status,public_key,profile_cipher,created_at,"
                "password_salt,password_hash,record_mac FROM users ORDER BY username COLLATE NOCASE"
            ).fetchall()
            return [dict(row) for row in rows]

        if operation == "update_user_status":
            self.connection.execute(
                "UPDATE users SET status=?,record_mac=? WHERE user_id=?",
                (data["status"], data["record_mac"], data["user_id"]),
            )
            self.connection.commit()
            return self.connection.total_changes > 0

        if operation == "update_profile":
            self.connection.execute(
                "UPDATE users SET profile_cipher=?,record_mac=? WHERE user_id=?",
                (data["profile_cipher"], data["record_mac"], data["user_id"]),
            )
            self.connection.commit()
            return self.connection.total_changes > 0

        if operation == "insert_chat":
            fields = ("chat_id", "chat_type", "title", "created_by", "created_at", "record_mac")
            self.connection.execute(
                f"INSERT INTO chats ({','.join(fields)}) VALUES ({','.join('?' for _ in fields)})",
                tuple(data[k] for k in fields),
            )
            self.connection.commit()
            return True

        if operation == "insert_member":
            self.connection.execute(
                "INSERT INTO chat_members(chat_id,user_id,joined_at,record_mac) VALUES (?,?,?,?)",
                (data["chat_id"], data["user_id"], data["joined_at"], data["record_mac"]),
            )
            self.connection.commit()
            return True

        if operation == "get_chat":
            row = self.connection.execute("SELECT * FROM chats WHERE chat_id=?", (data["chat_id"],)).fetchone()
            return self._dict(row)

        if operation == "get_chat_members":
            rows = self.connection.execute(
                "SELECT * FROM chat_members WHERE chat_id=? ORDER BY joined_at,user_id", (data["chat_id"],)
            ).fetchall()
            return [dict(row) for row in rows]

        if operation == "list_memberships":
            rows = self.connection.execute(
                "SELECT * FROM chat_members WHERE user_id=? ORDER BY joined_at", (data["user_id"],)
            ).fetchall()
            return [dict(row) for row in rows]

        if operation == "list_chats_for_user":
            rows = self.connection.execute(
                "SELECT c.* FROM chats c JOIN chat_members m ON c.chat_id=m.chat_id "
                "WHERE m.user_id=? ORDER BY c.created_at DESC", (data["user_id"],)
            ).fetchall()
            return [dict(row) for row in rows]

        if operation == "insert_message":
            # Keep the message row and its attachment metadata atomic. The actual
            # encrypted blob is written by component 4 before this transaction.
            with self.connection:
                self.connection.execute(
                    "INSERT INTO messages(message_id,chat_id,sender_id,kind,created_at,envelope_json,signature,storage_ref) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (
                        data["message_id"], data["chat_id"], data["sender_id"], data["kind"],
                        data["created_at"], data["envelope_json"], data["signature"], data.get("storage_ref", ""),
                    ),
                )
                attachment = data.get("attachment")
                if attachment:
                    fields = (
                        "attachment_id", "message_id", "original_name", "media_type",
                        "encrypted_path", "size_bytes", "sha256_ciphertext",
                    )
                    self.connection.execute(
                        f"INSERT INTO attachments ({','.join(fields)}) VALUES ({','.join('?' for _ in fields)})",
                        tuple(attachment[k] for k in fields),
                    )
            return True

        if operation == "get_message":
            row = self.connection.execute(
                "SELECT * FROM messages WHERE message_id=?", (data["message_id"],)
            ).fetchone()
            return self._dict(row)

        if operation == "get_attachment":
            row = self.connection.execute(
                "SELECT * FROM attachments WHERE message_id=?", (data["message_id"],)
            ).fetchone()
            return self._dict(row)

        if operation == "list_messages":
            rows = self.connection.execute(
                "SELECT * FROM messages WHERE chat_id=? ORDER BY created_at,message_id",
                (data["chat_id"],),
            ).fetchall()
            return [dict(row) for row in rows]

        if operation == "get_receipt":
            row = self.connection.execute(
                "SELECT * FROM read_receipts WHERE chat_id=? AND user_id=?",
                (data["chat_id"], data["user_id"]),
            ).fetchone()
            return self._dict(row)

        if operation == "set_receipt":
            self.connection.execute(
                "INSERT INTO read_receipts(chat_id,user_id,last_read_message_id,last_read_at,record_mac) "
                "VALUES (?,?,?,?,?) ON CONFLICT(chat_id,user_id) DO UPDATE SET "
                "last_read_message_id=excluded.last_read_message_id,"
                "last_read_at=excluded.last_read_at,record_mac=excluded.record_mac",
                (
                    data["chat_id"], data["user_id"], data["last_read_message_id"],
                    data["last_read_at"], data["record_mac"],
                ),
            )
            self.connection.commit()
            return True

        if operation == "get_profile":
            row = self.connection.execute(
                "SELECT user_id,profile_cipher FROM users WHERE user_id=?", (data["user_id"],)
            ).fetchone()
            return self._dict(row)

        raise ValueError(f"Unknown database operation: {operation}")

    def close(self) -> None:
        try:
            self.connection.close()
        except sqlite3.Error:
            pass
