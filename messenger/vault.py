"""Encrypted local key vault.

The vault is encrypted with a key derived from a master passphrase. It contains
signing keys, per-chat encryption keys and integrity keys. Losing the passphrase
means losing access to encrypted content; there is deliberately no password reset.
"""

from __future__ import annotations

import base64
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from .crypto import derive_vault_key, new_fernet_key
from .errors import VaultError


class KeyVault:
    FORMAT_VERSION = 1

    def __init__(self, path: Path, salt: bytes, key: bytes, data: dict[str, Any]):
        self.path = Path(path)
        self.salt = salt
        self._key = key
        self.data = data

    @classmethod
    def exists(cls, path: Path) -> bool:
        return Path(path).exists()

    @classmethod
    def create(cls, path: Path, password: str) -> "KeyVault":
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            raise VaultError("Хранилище ключей уже существует.")
        salt = os.urandom(16)
        key = derive_vault_key(password, salt)
        data: dict[str, Any] = {
            "version": cls.FORMAT_VERSION,
            "db_integrity_key": os.urandom(32).hex(),
            "journal_key": os.urandom(32).hex(),
            "journal_head": "",
            "output_approval_key": os.urandom(32).hex(),
            "pii_key": new_fernet_key(),
            "identities": {},
            "chat_keys": {},
            "seen_message_ids": [],
        }
        vault = cls(path, salt, key, data)
        vault.save()
        return vault

    @classmethod
    def unlock(cls, path: Path, password: str) -> "KeyVault":
        path = Path(path)
        if not path.exists():
            raise VaultError("Хранилище ключей не найдено.")
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if raw.get("version") != cls.FORMAT_VERSION:
                raise VaultError("Неподдерживаемая версия хранилища ключей.")
            salt = base64.b64decode(raw["salt"])
            key = derive_vault_key(password, salt)
            plaintext = Fernet(key).decrypt(raw["token"].encode("ascii"))
            data = json.loads(plaintext.decode("utf-8"))
            return cls(path, salt, key, data)
        except InvalidToken as exc:
            raise VaultError("Неверный мастер-пароль хранилища.") from exc
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            if isinstance(exc, VaultError):
                raise
            raise VaultError("Хранилище ключей повреждено или имеет неверный формат.") from exc

    def save(self) -> None:
        payload = {
            "version": self.FORMAT_VERSION,
            "salt": base64.b64encode(self.salt).decode("ascii"),
            "token": Fernet(self._key).encrypt(
                json.dumps(self.data, ensure_ascii=False, sort_keys=True).encode("utf-8")
            ).decode("ascii"),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=".vault-", suffix=".tmp", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                json.dump(payload, file, ensure_ascii=False, indent=2)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp_name, self.path)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    def set(self, key: str, value: Any, save: bool = True) -> None:
        self.data[key] = value
        if save:
            self.save()

    def identity_private_key(self, user_id: str) -> str:
        try:
            return self.data["identities"][user_id]
        except KeyError as exc:
            raise VaultError("Закрытый ключ пользователя отсутствует в хранилище.") from exc

    def chat_key(self, chat_id: str) -> str:
        try:
            return self.data["chat_keys"][chat_id]
        except KeyError as exc:
            raise VaultError("Ключ чата отсутствует в хранилище.") from exc
