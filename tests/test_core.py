from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from messenger.core import MessengerCore
from messenger.errors import AuthenticationError, IntegrityError, MessengerError, PolicyDenied, VaultError


MASTER = "Testing-Master-Password-2026"
ADMIN_PASSWORD = "Alice-Password-2026"
BOB_PASSWORD = "Bob-Password-2026"


class MessengerCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cyberimmune-test-")
        self.data_dir = Path(self.temp.name)
        self.core = MessengerCore.create(self.data_dir, MASTER)
        self.core.bootstrap_admin("alice", ADMIN_PASSWORD)
        self.admin = self.core.login("alice", ADMIN_PASSWORD)
        self.core.create_user(self.admin["session"], "bob", BOB_PASSWORD)
        self.bob = self.core.login("bob", BOB_PASSWORD)
        self.chat = self.core.create_chat(self.admin["session"], "personal", ["bob"])

    def tearDown(self):
        if getattr(self, "core", None):
            self.core.close()
        self.temp.cleanup()

    def test_text_message_is_encrypted_persisted_and_visible_to_member(self):
        result = self.core.send_text(self.admin["session"], self.chat["chat_id"], "Привет, Боб!")
        self.assertTrue(result["accepted"])
        history = self.core.fetch_history(self.bob["session"], self.chat["chat_id"])
        self.assertEqual(len(history["messages"]), 1)
        self.assertEqual(history["messages"][0]["content"], "Привет, Боб!")
        row = self.core.database.connection.execute("SELECT envelope_json FROM messages").fetchone()
        self.assertNotIn("Привет, Боб!", row[0])

    def test_attachment_is_encrypted_then_opened_from_temp_file(self):
        source = self.data_dir / "sample.png"
        source.write_bytes(b"\x89PNG\r\n\x1a\n" + b"educational-demo-image-bytes" * 10)
        result = self.core.send_attachment(self.admin["session"], self.chat["chat_id"], str(source))
        self.assertTrue(result["accepted"])
        history = self.core.fetch_history(self.bob["session"], self.chat["chat_id"])
        item = history["messages"][0]
        self.assertEqual(item["kind"], "photo")
        self.assertTrue(Path(item["content"]).exists())
        self.assertEqual(Path(item["content"]).read_bytes(), source.read_bytes())

    def test_group_chat_requires_three_accounts_and_supports_history(self):
        self.core.create_user(self.admin["session"], "carol", "Carol-Password-2026")
        group = self.core.create_chat(self.admin["session"], "group", ["bob", "carol"], "Учебная группа")
        self.assertEqual(group["title"], "Учебная группа")
        self.core.send_text(self.admin["session"], group["chat_id"], "Сообщение для группы")
        carol = self.core.login("carol", "Carol-Password-2026")
        history = self.core.fetch_history(carol["session"], group["chat_id"])
        self.assertEqual(history["messages"][0]["content"], "Сообщение для группы")

    def test_chat_history_survives_restart(self):
        self.core.send_text(self.admin["session"], self.chat["chat_id"], "Сохраняется после перезапуска")
        self.core.close()
        self.core = MessengerCore.unlock(self.data_dir, MASTER)
        bob = self.core.login("bob", BOB_PASSWORD)
        history = self.core.fetch_history(bob["session"], self.chat["chat_id"])
        self.assertEqual(history["messages"][0]["content"], "Сохраняется после перезапуска")

    def test_server_metadata_tampering_is_rejected(self):
        self.core.set_compromised("server", True)
        result = self.core.send_text(self.admin["session"], self.chat["chat_id"], "Не должно быть доставлено")
        self.assertFalse(result["accepted"])
        self.assertIn("подпись", result["reason"].lower())

    def test_storage_byte_tampering_is_rejected(self):
        source = self.data_dir / "file.jpg"
        source.write_bytes(b"fake-jpeg" * 100)
        self.core.set_compromised("storage", True)
        result = self.core.send_attachment(self.admin["session"], self.chat["chat_id"], str(source))
        self.assertFalse(result["accepted"])
        self.assertIn("хэш", result["reason"].lower())

    def test_notification_service_cannot_smuggle_message_content(self):
        self.core.set_compromised("notify", True)
        result = self.core.send_text(self.admin["session"], self.chat["chat_id"], "Секретный текст")
        self.assertTrue(result["accepted"])
        denied = self.core.monitor.denied
        self.assertTrue(any(x["source"] == "notify" and x["target"] == "ui" for x in denied))
        self.assertFalse(any("content" in n for n in self.core.ui_domain.notifications))

    def test_default_deny_blocks_unlisted_interaction(self):
        with self.assertRaises(PolicyDenied):
            self.core.monitor.call(self.core.ui_port, "database", "get_user_by_id", {"user_id": "bob"})
        self.assertTrue(self.core.monitor.denied)

    def test_database_account_tampering_is_detected(self):
        self.core.database.connection.execute(
            "UPDATE users SET status='blocked' WHERE username='bob'"
        )
        self.core.database.connection.commit()
        with self.assertRaises(IntegrityError):
            self.core.login("bob", BOB_PASSWORD)

    def test_personal_data_is_encrypted_at_rest(self):
        self.core.save_profile(self.bob["session"], "bob@example.test", "+7-900-000-00-00")
        row = self.core.database.connection.execute(
            "SELECT profile_cipher FROM users WHERE username='bob'"
        ).fetchone()
        self.assertNotIn("bob@example.test", row[0])
        profile = self.core.get_profile(self.bob["session"])
        self.assertEqual(profile["email"], "bob@example.test")

    def test_journal_detects_tampering(self):
        self.core.send_text(self.admin["session"], self.chat["chat_id"], "Аудит")
        self.assertTrue(self.core.verify_journal()["ok"])
        journal_path = self.data_dir / "journal.jsonl"
        lines = journal_path.read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[-1])
        entry["record"]["action"] = "changed"
        lines[-1] = json.dumps(entry, ensure_ascii=False)
        journal_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertFalse(self.core.verify_journal()["ok"])

    def test_blocked_account_cannot_log_in(self):
        self.core.set_user_status(self.admin["session"], self.bob["user_id"], "blocked")
        with self.assertRaises(MessengerError):
            self.core.login("bob", BOB_PASSWORD)

    def test_attachment_metadata_is_bound_to_signed_envelope(self):
        source = self.data_dir / "metadata-check.png"
        source.write_bytes(b"attachment-metadata-check" * 20)
        sent = self.core.send_attachment(self.admin["session"], self.chat["chat_id"], str(source))
        self.assertTrue(sent["accepted"])
        self.core.database.connection.execute(
            "UPDATE attachments SET original_name='replacement.png' WHERE message_id=?",
            (sent["message_id"],),
        )
        self.core.database.connection.commit()
        history = self.core.fetch_history(self.bob["session"], self.chat["chat_id"])
        self.assertEqual(history["messages"], [])

    def test_read_receipt_does_not_skip_unverified_message(self):
        sent = self.core.send_text(self.admin["session"], self.chat["chat_id"], "Проверяемая запись")
        self.core.database.connection.execute(
            "UPDATE messages SET envelope_json='{}' WHERE message_id=?", (sent["message_id"],)
        )
        self.core.database.connection.commit()
        with self.assertRaises(IntegrityError):
            self.core.mark_read(self.bob["session"], self.chat["chat_id"])
        receipt = self.core.database.connection.execute(
            "SELECT last_read_message_id FROM read_receipts WHERE chat_id=? AND user_id=?",
            (self.chat["chat_id"], self.bob["user_id"]),
        ).fetchone()
        self.assertIsNone(receipt)

    def test_non_admin_cannot_create_account(self):
        with self.assertRaises(MessengerError):
            self.core.create_user(self.bob["session"], "mallory", "Mallory-Password-2026")

    def test_non_member_cannot_read_chat(self):
        self.core.create_user(self.admin["session"], "carol", "Carol-Password-2026")
        carol = self.core.login("carol", "Carol-Password-2026")
        self.core.send_text(self.admin["session"], self.chat["chat_id"], "Только для участников")
        with self.assertRaises(MessengerError):
            self.core.fetch_history(carol["session"], self.chat["chat_id"])

    def test_wrong_master_password_is_rejected(self):
        self.core.close()
        self.core = None
        with self.assertRaises(VaultError):
            MessengerCore.unlock(self.data_dir, "Definitely-Wrong-Password")
        self.core = MessengerCore.unlock(self.data_dir, MASTER)
        self.admin = self.core.login("alice", ADMIN_PASSWORD)
        self.bob = self.core.login("bob", BOB_PASSWORD)

    def test_unread_count_and_read_receipt(self):
        self.core.send_text(self.admin["session"], self.chat["chat_id"], "Непрочитанное")
        chats = self.core.list_chats(self.bob["session"])
        self.assertEqual(chats[0]["unread"], 1)
        self.core.fetch_history(self.bob["session"], self.chat["chat_id"])
        self.core.mark_read(self.bob["session"], self.chat["chat_id"])
        chats_after = self.core.list_chats(self.bob["session"])
        self.assertEqual(chats_after[0]["unread"], 0)

    def test_attachment_above_old_fernet_boundary_is_accepted(self):
        # Fernet Base64 expansion used to make the effective limit smaller than
        # 25 MiB. A 19 MiB payload must still fit the advertised file-size limit.
        source = self.data_dir / "large-under-limit.png"
        payload = b"L" * (19 * 1024 * 1024)
        source.write_bytes(payload)
        result = self.core.send_attachment(self.admin["session"], self.chat["chat_id"], str(source))
        self.assertTrue(result["accepted"], result)
        history = self.core.fetch_history(self.bob["session"], self.chat["chat_id"])
        self.assertEqual(len(history["messages"]), 1)
        self.assertEqual(Path(history["messages"][0]["content"]).stat().st_size, len(payload))

    def test_attachment_survives_restart(self):
        source = self.data_dir / "persistent.png"
        payload = b"persistent-attachment" * 80
        source.write_bytes(payload)
        sent = self.core.send_attachment(self.admin["session"], self.chat["chat_id"], str(source))
        self.assertTrue(sent["accepted"])
        self.core.close()
        self.core = MessengerCore.unlock(self.data_dir, MASTER)
        bob = self.core.login("bob", BOB_PASSWORD)
        history = self.core.fetch_history(bob["session"], self.chat["chat_id"])
        self.assertEqual(len(history["messages"]), 1)
        self.assertEqual(Path(history["messages"][0]["content"]).read_bytes(), payload)

    def test_journal_detects_removed_tail(self):
        self.core.send_text(self.admin["session"], self.chat["chat_id"], "Запись для проверки удаления")
        self.assertTrue(self.core.verify_journal()["ok"])
        journal_path = self.data_dir / "journal.jsonl"
        lines = journal_path.read_text(encoding="utf-8").splitlines()
        journal_path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
        result = self.core.verify_journal()
        self.assertFalse(result["ok"])
        self.assertIn("удаление", result["message"].lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
