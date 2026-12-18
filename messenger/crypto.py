"""Cryptographic helpers used by the trusted components.

Fernet is used for authenticated symmetric encryption of local message content,
media bytes and profile fields. Ed25519 signs message envelopes. SHA-256 binds
ciphertext/media bytes to the signed envelope. PBKDF2-HMAC-SHA256 protects account passwords.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature

from .errors import IntegrityError, ValidationError


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def new_ed25519_keypair() -> tuple[str, str]:
    private = Ed25519PrivateKey.generate()
    private_raw = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private_raw.hex(), public_raw.hex()


def sign_dict(private_key_hex: str, payload: dict[str, Any]) -> str:
    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    return private.sign(canonical_json(payload)).hex()


def verify_dict(public_key_hex: str, payload: dict[str, Any], signature_hex: str) -> bool:
    try:
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        public.verify(bytes.fromhex(signature_hex), canonical_json(payload))
        return True
    except (ValueError, InvalidSignature, TypeError):
        return False


def encrypt_bytes(key: str, plaintext: bytes) -> bytes:
    return Fernet(key.encode("ascii") if isinstance(key, str) else key).encrypt(plaintext)


def decrypt_bytes(key: str, ciphertext: bytes) -> bytes:
    try:
        return Fernet(key.encode("ascii") if isinstance(key, str) else key).decrypt(ciphertext)
    except InvalidToken as exc:
        raise IntegrityError("Не удалось расшифровать данные: ключ или содержимое не совпадают.") from exc


def encrypt_text(key: str, text: str) -> str:
    return encrypt_bytes(key, text.encode("utf-8")).decode("ascii")


def decrypt_text(key: str, token: str) -> str:
    return decrypt_bytes(key, token.encode("ascii")).decode("utf-8")


def new_fernet_key() -> str:
    return Fernet.generate_key().decode("ascii")


def derive_vault_key(password: str, salt: bytes, iterations: int = 600_000) -> bytes:
    if not 10 <= len(password) <= 128:
        raise ValidationError("Мастер-пароль хранилища должен содержать от 10 до 128 символов.")
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)
    return base64.urlsafe_b64encode(derived)


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    if not 8 <= len(password) <= 128:
        raise ValidationError("Пароль пользователя должен содержать от 8 до 128 символов.")
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000, dklen=32)
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str, expected_hash: str) -> bool:
    try:
        salt = bytes.fromhex(salt_hex)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000, dklen=32)
        return hmac.compare_digest(actual.hex(), expected_hash)
    except (ValueError, TypeError):
        return False


def hmac_hex(key_hex: str, payload: bytes) -> str:
    return hmac.new(bytes.fromhex(key_hex), payload, hashlib.sha256).hexdigest()


def secure_compare(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))
