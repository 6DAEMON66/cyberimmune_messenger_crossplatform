"""Logical security domains (HLA components 2–11).

The UI is component 1 and SecurityMonitor is component 12. Each domain receives
an identity-bound monitor port and communicates only through the monitor.
"""

from __future__ import annotations

import json
import mimetypes
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet

from .crypto import (
    canonical_json,
    decrypt_bytes,
    encrypt_bytes,
    hash_password,
    hmac_hex,
    new_ed25519_keypair,
    new_fernet_key,
    sha256_hex,
    sign_dict,
    verify_dict,
    verify_password,
)
from .errors import (
    AuthenticationError,
    AuthorizationError,
    IntegrityError,
    PolicyDenied,
    StorageError,
    ValidationError,
    VaultError,
)


USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")
ALLOWED_EXTENSIONS = {
    ".jpg": "photo", ".jpeg": "photo", ".png": "photo", ".gif": "photo",
    ".webp": "photo", ".bmp": "photo",
    ".mp4": "video", ".mov": "video", ".avi": "video", ".mkv": "video",
    ".mp3": "voice", ".wav": "voice", ".ogg": "voice", ".m4a": "voice",
    ".flac": "voice",
}
MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
# Fernet adds PKCS7 padding, a 57-byte token header/MAC, then Base64 expansion.
MAX_ENCRYPTED_ATTACHMENT_BYTES = 4 * ((MAX_ATTACHMENT_BYTES + 75) // 3)
MAX_TEXT_CHARS = 10_000


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


class Domain:
    name = "domain"

    def __init__(self, core: Any):
        self.core = core
        self.vault = core.vault
        self.monitor = None
        self.port = None

    def bind(self, monitor, port) -> None:
        self.monitor = monitor
        self.port = port

    def call(self, target: str, operation: str, payload: dict[str, Any] | None = None):
        return self.monitor.call(self.port, target, operation, payload or {})


class DatabaseDomain(Domain):
    """HLA 9 — untrusted SQLite persistence; no cryptographic keys are provided."""

    def handle(self, operation: str, data: dict[str, Any]):
        return self.core.database.handle(operation, data)


class JournalDomain(Domain):
    """HLA 10 — trusted HMAC-chain audit journal."""

    def handle(self, operation: str, data: dict[str, Any]):
        return self.core.journal.handle(operation, data)


class SignerDomain(Domain):
    """HLA 2 — trusted input, encryption and Ed25519 signatures."""

    def _identity(self, user_id: str) -> tuple[str, str]:
        identities = self.vault.get("identities", {})
        private_hex = identities.get(user_id)
        if private_hex:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
            private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_hex))
            public = private.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ).hex()
            return private_hex, public
        private_hex, public_hex = new_ed25519_keypair()
        identities[user_id] = private_hex
        self.vault.data["identities"] = identities
        self.vault.save()
        return private_hex, public_hex

    def handle(self, operation: str, data: dict[str, Any]):
        if operation == "new_identity":
            _, public = self._identity(data["user_id"])
            return {"public_key": public}

        if operation == "new_chat_key":
            keys = self.vault.get("chat_keys", {})
            chat_id = data["chat_id"]
            if chat_id not in keys:
                keys[chat_id] = new_fernet_key()
                self.vault.data["chat_keys"] = keys
                self.vault.save()
            return {"created": True}

        if operation == "sign_admin_command":
            private, _ = self._identity(data["admin_id"])
            return {"signature": sign_dict(private, data["command"])}

        if operation == "prepare_text":
            authorized = self.call("guard", "authorize_send", {"session": data["session"], "chat_id": data["chat_id"]})
            text = str(data.get("text", ""))
            if not text.strip():
                raise ValidationError("Нельзя отправить пустое сообщение.")
            if len(text) > MAX_TEXT_CHARS:
                raise ValidationError(f"Текст сообщения превышает {MAX_TEXT_CHARS} символов.")
            chat_id = data["chat_id"]
            sender_id = authorized["sender_id"]
            message_id = uuid.uuid4().hex
            key = self.vault.chat_key(chat_id)
            encrypted = Fernet(key.encode("ascii")).encrypt(text.encode("utf-8")).decode("ascii")
            envelope = {
                "message_id": message_id,
                "chat_id": chat_id,
                "sender_id": sender_id,
                "kind": "text",
                "created_at": utc_now(),
                "body_ciphertext": encrypted,
                "attachment_ref": "",
                "file_name": "",
                "mime_type": "text/plain",
                "plain_size": len(text.encode("utf-8")),
                "plain_sha256": sha256_hex(text.encode("utf-8")),
                "cipher_sha256": sha256_hex(encrypted.encode("ascii")),
            }
            private, _ = self._identity(sender_id)
            signature = sign_dict(private, envelope)
            result = self.call(
                "message_server", "submit_message",
                {"envelope": envelope, "signature": signature, "blob": b""},
            )
            return result

        if operation == "prepare_attachment":
            authorized = self.call("guard", "authorize_send", {"session": data["session"], "chat_id": data["chat_id"]})
            path = Path(data["file_path"]).expanduser().resolve()
            if not path.is_file():
                raise ValidationError("Выбранный файл не найден.")
            extension = path.suffix.lower()
            kind = ALLOWED_EXTENSIONS.get(extension)
            if not kind:
                raise ValidationError("Поддерживаются изображения, видео и аудиофайлы распространённых форматов.")
            size = path.stat().st_size
            if size <= 0 or size > MAX_ATTACHMENT_BYTES:
                raise ValidationError("Размер вложения должен быть от 1 байта до 25 МБ.")
            plaintext = path.read_bytes()
            chat_id = data["chat_id"]
            sender_id = authorized["sender_id"]
            message_id = uuid.uuid4().hex
            encrypted = encrypt_bytes(self.vault.chat_key(chat_id), plaintext)
            mime_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
            envelope = {
                "message_id": message_id,
                "chat_id": chat_id,
                "sender_id": sender_id,
                "kind": kind,
                "created_at": utc_now(),
                "body_ciphertext": "",
                "attachment_ref": f"{message_id}.blob",
                "file_name": path.name[:180],
                "mime_type": mime_type,
                "plain_size": len(plaintext),
                "plain_sha256": sha256_hex(plaintext),
                "cipher_sha256": sha256_hex(encrypted),
            }
            private, _ = self._identity(sender_id)
            signature = sign_dict(private, envelope)
            result = self.call(
                "message_server", "submit_message",
                {"envelope": envelope, "signature": signature, "blob": encrypted},
            )
            return result

        raise ValueError(f"Unknown signer operation: {operation}")


class MessageServerDomain(Domain):
    """HLA 3 — untrusted message routing."""

    def __init__(self, core):
        super().__init__(core)
        self.compromised = False

    def handle(self, operation: str, data: dict[str, Any]):
        if operation != "submit_message":
            raise ValueError(f"Unknown server operation: {operation}")
        envelope = dict(data["envelope"])
        if self.compromised:
            # Negative scenario 1: alter signed message metadata while keeping
            # foreign-key identifiers valid, so Guard—not SQLite—rejects it.
            envelope["kind"] = "video" if envelope.get("kind") != "video" else "text"
        return self.call(
            "storage", "save_message",
            {"envelope": envelope, "signature": data["signature"], "blob": data.get("blob", b"")},
        )


class StorageDomain(Domain):
    """HLA 4 — untrusted storage of ciphertext and encrypted attachment bytes."""

    def __init__(self, core):
        super().__init__(core)
        self.compromised = False
        self.root = core.attachments_dir
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, storage_ref: str) -> Path:
        if not storage_ref or Path(storage_ref).name != storage_ref or not storage_ref.endswith(".blob"):
            raise StorageError("Некорректная ссылка на вложение.")
        path = (self.root / storage_ref).resolve()
        if self.root.resolve() not in path.parents:
            raise StorageError("Недопустимый путь к вложению.")
        return path

    def handle(self, operation: str, data: dict[str, Any]):
        if operation == "save_message":
            envelope = data["envelope"]
            blob = data.get("blob", b"")
            storage_ref = envelope.get("attachment_ref", "")
            if storage_ref:
                path = self._path(storage_ref)
                if path.exists():
                    raise StorageError("Вложение с таким идентификатором уже существует; перезапись запрещена.")
                if not blob or len(blob) > MAX_ENCRYPTED_ATTACHMENT_BYTES:
                    raise StorageError("Размер зашифрованного вложения вне допустимого диапазона.")
                temp = path.with_suffix(path.suffix + ".tmp")
                with temp.open("xb") as file:
                    file.write(blob)
                    file.flush()
                    os.fsync(file.fileno())
                os.replace(temp, path)
            elif blob:
                raise StorageError("Для сообщения без вложения переданы лишние бинарные данные.")
            try:
                self.call(
                    "database", "insert_message",
                    {
                        "message_id": envelope["message_id"],
                        "chat_id": envelope["chat_id"],
                        "sender_id": envelope["sender_id"],
                        "kind": envelope["kind"],
                        "created_at": envelope["created_at"],
                        "envelope_json": json.dumps(envelope, ensure_ascii=False, sort_keys=True),
                        "signature": data["signature"],
                        "storage_ref": storage_ref,
                        "attachment": ({
                            "attachment_id": envelope["message_id"],
                            "message_id": envelope["message_id"],
                            "original_name": envelope["file_name"],
                            "media_type": envelope["mime_type"],
                            "encrypted_path": storage_ref,
                            "size_bytes": envelope["plain_size"],
                            "sha256_ciphertext": envelope["cipher_sha256"],
                        } if storage_ref else None),
                    },
                )
            except Exception:
                # Do not leave an orphaned encrypted file if DB persistence fails.
                if storage_ref:
                    try:
                        self._path(storage_ref).unlink(missing_ok=True)
                    except OSError:
                        pass
                raise
            return self.call("guard", "validate_delivery", {"message_id": envelope["message_id"]})

        if operation == "read_blob":
            path = self._path(data["storage_ref"])
            if not path.exists():
                raise StorageError("Файл вложения отсутствует в хранилище.")
            if path.stat().st_size <= 0 or path.stat().st_size > MAX_ENCRYPTED_ATTACHMENT_BYTES:
                raise StorageError("Размер файла в хранилище вне допустимого диапазона.")
            content = path.read_bytes()
            if self.compromised and content:
                damaged = bytearray(content)
                damaged[0] ^= 0x01
                return bytes(damaged)
            return content

        raise ValueError(f"Unknown storage operation: {operation}")


class TrustedOutputDomain(Domain):
    """HLA 11 — decrypts only after receiving a Guard approval token."""

    def __init__(self, core):
        super().__init__(core)
        self.temp_dir = core.temp_dir
        self.temp_dir.mkdir(parents=True, exist_ok=True)

    def _check_approval(self, envelope: dict[str, Any], user_id: str, approval: str) -> None:
        key = self.vault.get("output_approval_key")
        payload = f"{user_id}|{envelope['message_id']}|{sha256_hex(canonical_json(envelope))}".encode()
        expected = __import__("hmac").new(bytes.fromhex(key), payload, __import__("hashlib").sha256).hexdigest()
        if not __import__("hmac").compare_digest(expected, approval):
            raise AuthorizationError("Доверенный вывод отклонил данные без разрешения Guard.")

    def handle(self, operation: str, data: dict[str, Any]):
        envelope = data["envelope"]
        user_id = data["user_id"]
        self._check_approval(envelope, user_id, data["approval"])
        key = self.vault.chat_key(envelope["chat_id"])
        if operation == "render_text":
            plaintext = decrypt_bytes(key, envelope["body_ciphertext"].encode("ascii"))
            if sha256_hex(plaintext) != envelope["plain_sha256"]:
                raise IntegrityError("Целостность расшифрованного текста не подтверждена.")
            return plaintext.decode("utf-8")
        if operation == "render_attachment":
            plaintext = decrypt_bytes(key, data["encrypted_blob"])
            if sha256_hex(plaintext) != envelope["plain_sha256"]:
                raise IntegrityError("Целостность расшифрованного вложения не подтверждена.")
            suffix = Path(envelope["file_name"]).suffix[:12]
            temp_path = self.temp_dir / f"{envelope['message_id']}{suffix}"
            temp_path.write_bytes(plaintext)
            try:
                os.chmod(temp_path, 0o600)
            except OSError:
                pass
            return str(temp_path)
        raise ValueError(f"Unknown output operation: {operation}")


class NotificationDomain(Domain):
    """HLA 6 — untrusted notification sender; it only receives a counter."""

    def __init__(self, core):
        super().__init__(core)
        self.compromised = False

    def handle(self, operation: str, data: dict[str, Any]):
        if operation != "push":
            raise ValueError(f"Unknown notification operation: {operation}")
        safe_payload = {
            "recipient_id": data["recipient_id"],
            "chat_id": data["chat_id"],
            "count": int(data["count"]),
        }
        if self.compromised:
            try:
                # Extra message text is rejected by monitor payload-shape validation.
                self.call(
                    "ui", "push_count",
                    {**safe_payload, "content": "Попытка раскрытия переписки"},
                )
            except PolicyDenied:
                pass
            return {"sent": False, "reason": "blocked_by_default_deny"}
        return self.call("ui", "push_count", safe_payload)


class AdminPanelDomain(Domain):
    """HLA 7 — deliberately untrusted admin UI; authority is checked by Guard."""

    def handle(self, operation: str, data: dict[str, Any]):
        if operation == "create_user":
            return self.call("guard", "admin_create_user", data)
        if operation == "set_user_status":
            return self.call("guard", "admin_set_user_status", data)
        raise ValueError(f"Unknown admin-panel operation: {operation}")


class PiiDomain(Domain):
    """HLA 8 — encrypts profile data and delegates authorization to Guard."""

    def handle(self, operation: str, data: dict[str, Any]):
        if operation == "save_profile":
            authorization = self.call(
                "guard", "authorize_pii",
                {"session": data["session"], "target_id": "self", "write": True},
            )
            profile = {
                "email": str(data.get("email", "")).strip()[:254],
                "phone": str(data.get("phone", "")).strip()[:40],
            }
            token = Fernet(self.vault.get("pii_key").encode("ascii")).encrypt(
                canonical_json(profile)
            ).decode("ascii")
            self.call(
                "guard", "update_profile_cipher",
                {"session": data["session"], "target_id": authorization["target_id"], "profile_cipher": token},
            )
            return {"saved": True}
        if operation == "get_profile":
            authorization = self.call(
                "guard", "authorize_pii",
                {"session": data["session"], "target_id": data.get("target_id", "self"), "write": False},
            )
            token = authorization.get("profile_cipher", "")
            if not token:
                return {"email": "", "phone": ""}
            try:
                raw = Fernet(self.vault.get("pii_key").encode("ascii")).decrypt(token.encode("ascii"))
                return json.loads(raw.decode("utf-8"))
            except Exception as exc:
                raise IntegrityError("Не удалось расшифровать профильные данные.") from exc
        raise ValueError(f"Unknown PII operation: {operation}")


class AccessGuardDomain(Domain):
    """HLA 5 — trusted signature, membership, status and integrity checks."""

    def __init__(self, core):
        super().__init__(core)
        self.sessions: dict[str, str] = {}
        self.output_key = self.vault.get("output_approval_key")

    def _record_mac(self, table: str, record: dict[str, Any]) -> str:
        unsigned = {k: v for k, v in record.items() if k != "record_mac"}
        return hmac_hex(self.vault.get("db_integrity_key"), table.encode("utf-8") + b"|" + canonical_json(unsigned))

    def _stamp(self, table: str, record: dict[str, Any]) -> dict[str, Any]:
        result = dict(record)
        result["record_mac"] = self._record_mac(table, result)
        return result

    def _verify_record(self, table: str, record: dict[str, Any] | None) -> dict[str, Any]:
        if not record:
            raise AuthorizationError("Запись не найдена.")
        expected = self._record_mac(table, record)
        if not __import__("hmac").compare_digest(str(record.get("record_mac", "")), expected):
            self.call("journal", "append", {"actor": "guard", "action": "database_record_tampering", "details": {"table": table}})
            raise IntegrityError(f"Нарушена целостность записи {table} в БД.")
        return record

    def _user(self, user_id: str) -> dict[str, Any]:
        record = self.call("database", "get_user_by_id", {"user_id": user_id})
        return self._verify_record("user", record)

    def _session_user(self, session: str, require_active: bool = True) -> dict[str, Any]:
        user_id = self.sessions.get(session)
        if not user_id:
            raise AuthenticationError("Сессия истекла. Войдите снова.")
        user = self._user(user_id)
        if require_active and user["status"] != "active":
            self.sessions.pop(session, None)
            raise AuthorizationError("Учётная запись заблокирована.")
        return user

    def _admin(self, session: str) -> dict[str, Any]:
        user = self._session_user(session)
        if user["role"] != "admin":
            raise AuthorizationError("Операция доступна только администратору.")
        return user

    def _chat(self, chat_id: str) -> dict[str, Any]:
        return self._verify_record("chat", self.call("database", "get_chat", {"chat_id": chat_id}))

    def _members(self, chat_id: str) -> list[dict[str, Any]]:
        rows = self.call("database", "get_chat_members", {"chat_id": chat_id})
        verified = [self._verify_record("membership", row) for row in rows]
        if not verified:
            raise IntegrityError("У чата отсутствуют проверенные участники.")
        return verified

    def _is_member(self, chat_id: str, user_id: str) -> bool:
        return any(row["user_id"] == user_id for row in self._members(chat_id))

    def _sign_admin_action(self, admin: dict[str, Any], command: dict[str, Any]) -> None:
        result = self.call("signer", "sign_admin_command", {"admin_id": admin["user_id"], "command": command})
        if not verify_dict(admin["public_key"], command, result["signature"]):
            raise IntegrityError("Подпись административной команды не прошла проверку.")

    def _journal(self, actor: str, action: str, details: dict[str, Any] | None = None) -> None:
        self.call("journal", "append", {"actor": actor, "action": action, "details": details or {}})

    def _approval(self, envelope: dict[str, Any], user_id: str) -> str:
        payload = f"{user_id}|{envelope['message_id']}|{sha256_hex(canonical_json(envelope))}".encode()
        return __import__("hmac").new(bytes.fromhex(self.output_key), payload, __import__("hashlib").sha256).hexdigest()

    def _verify_message(self, row: dict[str, Any], viewer_id: str | None = None) -> tuple[dict[str, Any], bytes | None]:
        try:
            envelope = json.loads(row["envelope_json"])
        except (ValueError, KeyError, TypeError) as exc:
            raise IntegrityError("Повреждены метаданные сообщения.") from exc
        if not isinstance(envelope, dict):
            raise IntegrityError("Конверт сообщения имеет неверную структуру.")
        required = {
            "message_id", "chat_id", "sender_id", "kind", "created_at", "body_ciphertext",
            "attachment_ref", "file_name", "mime_type", "plain_size", "plain_sha256", "cipher_sha256",
        }
        if not required.issubset(envelope):
            raise IntegrityError("В конверте сообщения отсутствуют обязательные поля.")
        if envelope.get("message_id") != row["message_id"] or envelope.get("chat_id") != row["chat_id"]:
            raise IntegrityError("Идентификаторы сообщения не совпадают с записью БД.")
        if not isinstance(envelope["kind"], str) or envelope["kind"] not in {"text", "photo", "video", "voice"}:
            raise IntegrityError("Недопустимый тип сообщения.")
        for field in ("message_id", "chat_id", "sender_id", "created_at", "body_ciphertext",
                      "attachment_ref", "file_name", "mime_type", "plain_sha256", "cipher_sha256"):
            if not isinstance(envelope[field], str):
                raise IntegrityError(f"Поле {field} имеет неверный тип.")
        if not envelope["sender_id"] or not envelope["chat_id"] or not envelope["message_id"]:
            raise IntegrityError("В конверте отсутствует обязательный идентификатор.")
        if type(envelope["plain_size"]) is not int or envelope["plain_size"] < 0:
            raise IntegrityError("Неверный размер сообщения или вложения.")
        for hash_field in ("plain_sha256", "cipher_sha256"):
            value = envelope[hash_field]
            if len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value):
                raise IntegrityError(f"Поле {hash_field} не является SHA-256 в hex-формате.")
        sender = self._user(envelope["sender_id"])
        chat = self._chat(envelope["chat_id"])
        members = self._members(envelope["chat_id"])
        member_ids = {item["user_id"] for item in members}
        if envelope["sender_id"] not in member_ids:
            raise AuthorizationError("Отправитель не является участником чата.")
        if sender["status"] != "active":
            raise AuthorizationError("Отправитель заблокирован.")
        if viewer_id and viewer_id not in member_ids:
            raise AuthorizationError("Пользователь не состоит в чате.")
        if not verify_dict(sender["public_key"], envelope, row["signature"]):
            raise IntegrityError("Подпись сообщения не совпадает с содержимым.")
        if row.get("storage_ref", "") != envelope.get("attachment_ref", ""):
            raise IntegrityError("Ссылка на вложение не совпадает с подписанными метаданными.")
        blob = None
        if envelope["kind"] == "text":
            if envelope["attachment_ref"] or envelope["file_name"] or envelope["mime_type"] != "text/plain":
                raise IntegrityError("Текстовое сообщение содержит некорректные поля вложения.")
            if not envelope["body_ciphertext"] or not envelope["body_ciphertext"].isascii():
                raise IntegrityError("Зашифрованный текст имеет неверный формат.")
            if not 1 <= envelope["plain_size"] <= MAX_TEXT_CHARS * 4:
                raise IntegrityError("Размер текстового сообщения вне допустимого диапазона.")
            if sha256_hex(envelope["body_ciphertext"].encode("ascii")) != envelope["cipher_sha256"]:
                raise IntegrityError("Хэш зашифрованного текста не совпадает.")
        else:
            if not envelope["attachment_ref"] or envelope["body_ciphertext"]:
                raise IntegrityError("Медиа-сообщение содержит некорректные поля содержимого.")
            if envelope["attachment_ref"] != f"{envelope['message_id']}.blob":
                raise IntegrityError("Некорректная ссылка на вложение.")
            if (not envelope["file_name"] or "/" in envelope["file_name"] or "\\" in envelope["file_name"]
                    or not 1 <= envelope["plain_size"] <= MAX_ATTACHMENT_BYTES):
                raise IntegrityError("Некорректные имя или размер вложения.")
            extension = Path(envelope["file_name"]).suffix.lower()
            if ALLOWED_EXTENSIONS.get(extension) != envelope["kind"]:
                raise IntegrityError("Тип вложения не соответствует расширению файла.")
            attachment = self.call("database", "get_attachment", {"message_id": envelope["message_id"]})
            if not attachment:
                raise IntegrityError("В БД отсутствуют метаданные вложения.")
            expected_metadata = {
                "attachment_id": envelope["message_id"],
                "original_name": envelope["file_name"],
                "media_type": envelope["mime_type"],
                "encrypted_path": envelope["attachment_ref"],
                "size_bytes": envelope["plain_size"],
                "sha256_ciphertext": envelope["cipher_sha256"],
            }
            if any(attachment.get(key) != value for key, value in expected_metadata.items()):
                raise IntegrityError("Метаданные вложения в БД не совпадают с подписанными данными.")
            blob = self.call("storage", "read_blob", {"storage_ref": envelope["attachment_ref"]})
            if sha256_hex(blob) != envelope["cipher_sha256"]:
                raise IntegrityError("Хэш вложения не совпадает: файл мог быть подменён.")
        return envelope, blob

    def _unread_count(self, user_id: str, chat_id: str) -> int:
        receipt = self.call("database", "get_receipt", {"chat_id": chat_id, "user_id": user_id})
        if receipt:
            self._verify_record("receipt", receipt)
            last_read = receipt["last_read_at"]
        else:
            last_read = ""
        messages = self.call("database", "list_messages", {"chat_id": chat_id})
        count = 0
        for row in messages:
            try:
                envelope, _ = self._verify_message(row, viewer_id=user_id)
                if envelope["sender_id"] != user_id and envelope["created_at"] > last_read:
                    count += 1
            except (IntegrityError, AuthorizationError, PolicyDenied, StorageError, VaultError):
                continue
        return count

    def handle(self, operation: str, data: dict[str, Any]):
        if operation == "bootstrap_admin":
            if self.call("database", "count_users", {}) != 0:
                raise AuthorizationError("Первичная настройка уже выполнена.")
            username = data["username"].strip()
            password = data["password"]
            if not USERNAME_RE.fullmatch(username):
                raise ValidationError("Имя пользователя: 3–30 латинских букв, цифр, точка, дефис или подчёркивание.")
            salt, digest = hash_password(password)
            user_id = uuid.uuid4().hex
            identity = self.call("signer", "new_identity", {"user_id": user_id})
            row = self._stamp("user", {
                "user_id": user_id, "username": username, "password_salt": salt,
                "password_hash": digest, "role": "admin", "status": "active",
                "public_key": identity["public_key"], "profile_cipher": "", "created_at": utc_now(),
            })
            self.call("database", "insert_user", row)
            self._journal("bootstrap", "initial_admin_created", {"user_id": user_id})
            return {"created": True, "username": username}

        if operation == "login":
            username = data["username"].strip()
            row = self.call("database", "get_user_by_username", {"username": username})
            if not row:
                self._journal("auth", "login_failed", {"username": username})
                raise AuthenticationError("Неверное имя пользователя или пароль.")
            self._verify_record("user", row)
            if row["status"] != "active":
                raise AuthenticationError("Учётная запись заблокирована.")
            if not verify_password(data["password"], row["password_salt"], row["password_hash"]):
                self._journal("auth", "login_failed", {"username": username})
                raise AuthenticationError("Неверное имя пользователя или пароль.")
            session = uuid.uuid4().hex
            self.sessions[session] = row["user_id"]
            self._journal(row["user_id"], "login_success", {})
            return {"session": session, "user_id": row["user_id"], "username": row["username"], "role": row["role"]}

        if operation == "logout":
            user_id = self.sessions.pop(data.get("session", ""), "")
            if user_id:
                self._journal(user_id, "logout", {})
            return {"ok": True}

        if operation == "admin_create_user":
            admin = self._admin(data["session"])
            username = str(data["username"]).strip()
            if not USERNAME_RE.fullmatch(username):
                raise ValidationError("Имя пользователя: 3–30 латинских букв, цифр, точка, дефис или подчёркивание.")
            existing = self.call("database", "get_user_by_username", {"username": username})
            if existing:
                self._verify_record("user", existing)
                raise ValidationError("Пользователь с таким именем уже существует.")
            role = data.get("role", "user")
            if role not in {"user", "admin"}:
                raise ValidationError("Недопустимая роль пользователя.")
            salt, digest = hash_password(data["password"])
            user_id = uuid.uuid4().hex
            identity = self.call("signer", "new_identity", {"user_id": user_id})
            command = {
                "action": "create_user", "admin_id": admin["user_id"], "target_id": user_id,
                "username": username, "role": role, "status": "active",
            }
            self._sign_admin_action(admin, command)
            row = self._stamp("user", {
                "user_id": user_id, "username": username, "password_salt": salt,
                "password_hash": digest, "role": role, "status": "active",
                "public_key": identity["public_key"], "profile_cipher": "", "created_at": utc_now(),
            })
            self.call("database", "insert_user", row)
            self._journal(admin["user_id"], "user_created", {"target_id": user_id, "role": role})
            return {"created": True, "user_id": user_id, "username": username, "role": role}

        if operation == "admin_set_user_status":
            admin = self._admin(data["session"])
            target = self._user(data["target_id"])
            status = data["status"]
            if status not in {"active", "blocked"}:
                raise ValidationError("Статус должен быть active или blocked.")
            if target["user_id"] == admin["user_id"] and status == "blocked":
                raise ValidationError("Администратор не может заблокировать сам себя.")
            command = {
                "action": "set_user_status", "admin_id": admin["user_id"],
                "target_id": target["user_id"], "status": status,
            }
            self._sign_admin_action(admin, command)
            updated = dict(target)
            updated["status"] = status
            updated["record_mac"] = self._record_mac("user", updated)
            self.call("database", "update_user_status", {
                "user_id": target["user_id"], "status": status, "record_mac": updated["record_mac"],
            })
            if status == "blocked":
                for token, uid in list(self.sessions.items()):
                    if uid == target["user_id"]:
                        self.sessions.pop(token, None)
            self._journal(admin["user_id"], "user_status_changed", {"target_id": target["user_id"], "status": status})
            return {"updated": True, "username": target["username"], "status": status}

        if operation == "create_chat":
            creator = self._session_user(data["session"])
            chat_type = data["chat_type"]
            if chat_type not in {"personal", "group"}:
                raise ValidationError("Тип чата должен быть personal или group.")
            usernames = [str(x).strip() for x in data.get("participants", [])]
            if len(usernames) != len(set(x.lower() for x in usernames)):
                raise ValidationError("Участники чата не должны повторяться.")
            rows = [self._user_by_username(name) for name in usernames]
            if any(row["status"] != "active" for row in rows):
                raise AuthorizationError("В чате нельзя добавить заблокированного пользователя.")
            member_ids = [creator["user_id"]] + [row["user_id"] for row in rows if row["user_id"] != creator["user_id"]]
            member_ids = list(dict.fromkeys(member_ids))
            if chat_type == "personal" and len(member_ids) != 2:
                raise ValidationError("Для личного чата нужен ровно один собеседник.")
            if chat_type == "group" and len(member_ids) < 3:
                raise ValidationError("Для группового чата нужно не менее трёх участников вместе с вами.")
            title = str(data.get("title", "")).strip()[:80]
            if chat_type == "group" and not title:
                raise ValidationError("Укажите название группового чата.")
            chat_id = uuid.uuid4().hex
            self.call("signer", "new_chat_key", {"chat_id": chat_id})
            if chat_type == "personal":
                other = next(uid for uid in member_ids if uid != creator["user_id"])
                title = self._user(other)["username"]
            chat = self._stamp("chat", {
                "chat_id": chat_id, "chat_type": chat_type, "title": title,
                "created_by": creator["user_id"], "created_at": utc_now(),
            })
            self.call("database", "insert_chat", chat)
            for uid in member_ids:
                member = self._stamp("membership", {"chat_id": chat_id, "user_id": uid, "joined_at": utc_now()})
                self.call("database", "insert_member", member)
            self._journal(creator["user_id"], "chat_created", {"chat_id": chat_id, "chat_type": chat_type, "members": len(member_ids)})
            return {"chat_id": chat_id, "title": title, "chat_type": chat_type}

        if operation == "list_chats":
            user = self._session_user(data["session"])
            chats = self.call("database", "list_chats_for_user", {"user_id": user["user_id"]})
            result = []
            for chat in chats:
                self._verify_record("chat", chat)
                members = self._members(chat["chat_id"])
                member_ids = [m["user_id"] for m in members]
                if user["user_id"] not in member_ids:
                    continue
                if chat["chat_type"] == "personal":
                    other = next((uid for uid in member_ids if uid != user["user_id"]), "")
                    title = self._user(other)["username"] if other else chat["title"]
                else:
                    title = chat["title"]
                unread = self._unread_count(user["user_id"], chat["chat_id"])
                result.append({
                    "chat_id": chat["chat_id"], "title": title, "chat_type": chat["chat_type"],
                    "members": member_ids, "unread": unread,
                })
            return result

        if operation == "authorize_send":
            user = self._session_user(data["session"])
            chat = self._chat(data["chat_id"])
            if not self._is_member(chat["chat_id"], user["user_id"]):
                raise AuthorizationError("Нельзя отправлять сообщения в чужой чат.")
            return {"sender_id": user["user_id"], "chat_id": chat["chat_id"]}

        if operation == "validate_delivery":
            message_id = data["message_id"]
            row = self.call("database", "get_message", {"message_id": message_id})
            if not row:
                return {"accepted": False, "reason": "message_not_found"}
            try:
                envelope, _ = self._verify_message(row)
                seen = set(self.vault.get("seen_message_ids", []))
                if message_id in seen:
                    raise IntegrityError("Повторная доставка ранее принятого сообщения.")
                seen.add(message_id)
                # Bound local metadata growth for a teaching prototype.
                self.vault.data["seen_message_ids"] = list(seen)[-100_000:]
                self.vault.save()
            except (IntegrityError, AuthorizationError, VaultError, StorageError) as exc:
                self._journal("guard", "message_rejected", {"message_id": message_id, "reason": str(exc)[:180]})
                return {"accepted": False, "reason": str(exc)}
            self._journal("guard", "message_accepted", {"message_id": message_id, "chat_id": envelope["chat_id"]})
            for member in self._members(envelope["chat_id"]):
                recipient = self._user(member["user_id"])
                if recipient["user_id"] == envelope["sender_id"] or recipient["status"] != "active":
                    continue
                count = self._unread_count(recipient["user_id"], envelope["chat_id"])
                self.call("notify", "push", {
                    "recipient_id": recipient["user_id"], "chat_id": envelope["chat_id"], "count": count,
                })
            return {"accepted": True, "message_id": message_id}

        if operation == "fetch_history":
            user = self._session_user(data["session"])
            chat_id = data["chat_id"]
            chat = self._chat(chat_id)
            if not self._is_member(chat_id, user["user_id"]):
                raise AuthorizationError("Вы не состоите в этом чате.")
            rows = self.call("database", "list_messages", {"chat_id": chat_id})
            result = []
            for row in rows:
                try:
                    envelope, blob = self._verify_message(row, viewer_id=user["user_id"])
                    approval = self._approval(envelope, user["user_id"])
                    if envelope["kind"] == "text":
                        content = self.call("output", "render_text", {
                            "envelope": envelope, "user_id": user["user_id"], "approval": approval,
                        })
                    else:
                        content = self.call("output", "render_attachment", {
                            "envelope": envelope, "user_id": user["user_id"],
                            "approval": approval, "encrypted_blob": blob,
                        })
                    sender = self._user(envelope["sender_id"])
                    result.append({
                        "message_id": envelope["message_id"], "sender": sender["username"],
                        "sender_id": sender["user_id"], "kind": envelope["kind"],
                        "created_at": envelope["created_at"], "content": content,
                        "file_name": envelope["file_name"],
                    })
                except (IntegrityError, AuthorizationError, StorageError, VaultError) as exc:
                    self._journal("guard", "history_item_rejected", {"message_id": row.get("message_id", ""), "reason": str(exc)[:160]})
            return {"chat": {"chat_id": chat_id, "title": chat["title"]}, "messages": result}

        if operation == "mark_read":
            user = self._session_user(data["session"])
            chat_id = data["chat_id"]
            if not self._is_member(chat_id, user["user_id"]):
                raise AuthorizationError("Вы не состоите в этом чате.")
            rows = self.call("database", "list_messages", {"chat_id": chat_id})
            for row in rows:
                self._verify_message(row, viewer_id=user["user_id"])
            last_id = rows[-1]["message_id"] if rows else ""
            last_at = rows[-1]["created_at"] if rows else ""
            record = self._stamp("receipt", {
                "chat_id": chat_id, "user_id": user["user_id"],
                "last_read_message_id": last_id, "last_read_at": last_at,
            })
            self.call("database", "set_receipt", record)
            self._journal(user["user_id"], "chat_read", {"chat_id": chat_id, "last_message_id": last_id})
            return {"ok": True}

        if operation == "authorize_pii":
            user = self._session_user(data["session"])
            target_id = user["user_id"] if data.get("target_id") == "self" else data["target_id"]
            if target_id != user["user_id"] and user["role"] != "admin":
                raise AuthorizationError("Нельзя просматривать профиль другого пользователя.")
            target = self._user(target_id)
            if data.get("write") and target_id != user["user_id"] and user["role"] != "admin":
                raise AuthorizationError("Недостаточно прав для изменения профиля.")
            return {"target_id": target_id, "profile_cipher": target.get("profile_cipher", "")}

        if operation == "update_profile_cipher":
            user = self._session_user(data["session"])
            target_id = data["target_id"]
            if target_id != user["user_id"] and user["role"] != "admin":
                raise AuthorizationError("Недостаточно прав для изменения профиля.")
            target = self._user(target_id)
            updated = dict(target)
            updated["profile_cipher"] = data["profile_cipher"]
            mac = self._record_mac("user", updated)
            self.call("database", "update_profile", {
                "user_id": target_id, "profile_cipher": data["profile_cipher"], "record_mac": mac,
            })
            self._journal(user["user_id"], "profile_updated", {"target_id": target_id})
            return {"saved": True}

        if operation == "admin_list_users":
            self._admin(data["session"])
            rows = self.call("database", "list_users", {})
            return [
                {"user_id": u["user_id"], "username": u["username"], "role": u["role"], "status": u["status"]}
                for u in (self._verify_record("user", row) for row in rows)
            ]

        raise ValueError(f"Unknown guard operation: {operation}")

    def _user_by_username(self, username: str) -> dict[str, Any]:
        row = self.call("database", "get_user_by_username", {"username": username})
        return self._verify_record("user", row)


class MessengerUIDomain(Domain):
    """HLA 1 — UI notification endpoint. It never accepts message bodies."""

    def __init__(self, core):
        super().__init__(core)
        self.notifications: list[dict[str, Any]] = []

    def handle(self, operation: str, data: dict[str, Any]):
        if operation != "push_count":
            raise PolicyDenied("Клиентский интерфейс не принимает эту операцию от данного компонента.")
        notification = {
            "recipient_id": data["recipient_id"],
            "chat_id": data["chat_id"],
            "count": int(data["count"]),
            "received_at": utc_now(),
        }
        self.notifications.append(notification)
        if self.core.notification_callback:
            self.core.notification_callback(notification)
        return {"delivered": True}

