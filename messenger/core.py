"""Application composition root and public API for the desktop messenger."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any, Callable

from .database import DatabaseDomain as SQLiteDatabase
from .domains import (
    AccessGuardDomain,
    AdminPanelDomain,
    DatabaseDomain,
    JournalDomain,
    MessageServerDomain,
    MessengerUIDomain,
    NotificationDomain,
    PiiDomain,
    SignerDomain,
    StorageDomain,
    TrustedOutputDomain,
)
from .errors import VaultError
from .journal import JournalDomain as JournalStore
from .monitor import SecurityMonitor
from .vault import KeyVault


class MessengerCore:
    """Local messenger core. All components communicate via SecurityMonitor."""

    def __init__(self, data_dir: Path, vault: KeyVault):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.vault = vault
        self.attachments_dir = self.data_dir / "attachments"
        self.temp_dir = self.data_dir / "temp"
        self.database = SQLiteDatabase(self.data_dir / "messenger.sqlite3")
        self.journal = JournalStore(self.data_dir / "journal.jsonl", vault)
        self.notification_callback: Callable[[dict[str, Any]], None] | None = None
        self.monitor = SecurityMonitor()

        self.ui_domain = MessengerUIDomain(self)
        components = [
            ("ui", self.ui_domain),
            ("database", DatabaseDomain(self)),
            ("journal", JournalDomain(self)),
            ("signer", SignerDomain(self)),
            ("message_server", MessageServerDomain(self)),
            ("storage", StorageDomain(self)),
            ("output", TrustedOutputDomain(self)),
            ("notify", NotificationDomain(self)),
            ("admin_panel", AdminPanelDomain(self)),
            ("pii", PiiDomain(self)),
            ("guard", AccessGuardDomain(self)),
        ]
        for name, component in components:
            self.monitor.register(name, component)
        self.ui_port = self.monitor.port("ui")
        self.monitor.register("security_monitor", self.monitor)
        self.monitor.enable_journal_denials()

    @classmethod
    def create(cls, data_dir: Path, master_password: str) -> "MessengerCore":
        data_dir = Path(data_dir)
        data_dir.mkdir(parents=True, exist_ok=True)
        vault = KeyVault.create(data_dir / "vault.json", master_password)
        return cls(data_dir, vault)

    @classmethod
    def unlock(cls, data_dir: Path, master_password: str) -> "MessengerCore":
        data_dir = Path(data_dir)
        vault = KeyVault.unlock(data_dir / "vault.json", master_password)
        return cls(data_dir, vault)

    @staticmethod
    def is_initialized(data_dir: Path) -> bool:
        return KeyVault.exists(Path(data_dir) / "vault.json")

    def bootstrap_admin(self, username: str, password: str) -> dict[str, Any]:
        return self.monitor.call(
            self.ui_port, "guard", "bootstrap_admin", {"username": username, "password": password}
        )

    def login(self, username: str, password: str) -> dict[str, Any]:
        return self.monitor.call(self.ui_port, "guard", "login", {"username": username, "password": password})

    def logout(self, session: str) -> dict[str, Any]:
        return self.monitor.call(self.ui_port, "guard", "logout", {"session": session})

    def create_chat(self, session: str, chat_type: str, participants: list[str], title: str = "") -> dict[str, Any]:
        return self.monitor.call(
            self.ui_port, "guard", "create_chat",
            {"session": session, "chat_type": chat_type, "participants": participants, "title": title},
        )

    def list_chats(self, session: str) -> list[dict[str, Any]]:
        return self.monitor.call(self.ui_port, "guard", "list_chats", {"session": session})

    def send_text(self, session: str, chat_id: str, text: str) -> dict[str, Any]:
        return self.monitor.call(
            self.ui_port, "signer", "prepare_text", {"session": session, "chat_id": chat_id, "text": text}
        )

    def send_attachment(self, session: str, chat_id: str, file_path: str) -> dict[str, Any]:
        return self.monitor.call(
            self.ui_port, "signer", "prepare_attachment",
            {"session": session, "chat_id": chat_id, "file_path": file_path},
        )

    def fetch_history(self, session: str, chat_id: str) -> dict[str, Any]:
        return self.monitor.call(self.ui_port, "guard", "fetch_history", {"session": session, "chat_id": chat_id})

    def mark_read(self, session: str, chat_id: str) -> dict[str, Any]:
        return self.monitor.call(self.ui_port, "guard", "mark_read", {"session": session, "chat_id": chat_id})

    def create_user(self, session: str, username: str, password: str, role: str = "user") -> dict[str, Any]:
        return self.monitor.call(
            self.ui_port, "admin_panel", "create_user",
            {"session": session, "username": username, "password": password, "role": role},
        )

    def set_user_status(self, session: str, target_id: str, status: str) -> dict[str, Any]:
        return self.monitor.call(
            self.ui_port, "admin_panel", "set_user_status",
            {"session": session, "target_id": target_id, "status": status},
        )

    def list_users(self, session: str) -> list[dict[str, Any]]:
        return self.monitor.call(self.ui_port, "guard", "admin_list_users", {"session": session})

    def save_profile(self, session: str, email: str, phone: str) -> dict[str, Any]:
        return self.monitor.call(
            self.ui_port, "pii", "save_profile", {"session": session, "email": email, "phone": phone}
        )

    def get_profile(self, session: str, target_id: str | None = None) -> dict[str, Any]:
        return self.monitor.call(
            self.ui_port, "pii", "get_profile", {"session": session, "target_id": target_id or "self"}
        )

    def verify_journal(self) -> dict[str, Any]:
        return self.monitor.call(self.ui_port, "journal", "verify", {})

    def set_compromised(self, component: str, enabled: bool = True) -> None:
        mapping = {
            "server": self.monitor._handlers["message_server"],
            "storage": self.monitor._handlers["storage"],
            "notify": self.monitor._handlers["notify"],
        }
        if component not in mapping:
            raise ValueError("Можно имитировать компрометацию server, storage или notify.")
        mapping[component].compromised = enabled

    def close(self) -> None:
        self.database.close()
        # Temporary decrypted files are removed on normal application shutdown.
        try:
            shutil.rmtree(self.temp_dir, ignore_errors=True)
        except OSError:
            pass

