import unittest
from monitor import System

MSG = {"from": "alice", "chat": "ab", "kind": "text", "content": "Привет"}


class SecurityTests(unittest.TestCase):
    def test_base_and_media(self):
        with System() as s:
            for kind in ("text", "photo", "video", "voice"):
                shown = s.send("signer", "compose", {**MSG, "kind": kind})
                self.assertEqual((shown[0]["to"], shown[0]["content"]), ("bob", "Привет"))
            self.assertEqual(len(s.send("signer", "compose", {**MSG, "chat": "group"})), 2)

    def test_1_app_cannot_bypass_signer(self):
        with System() as s:  # посторонний домен пытается отправить текст
            self.assertEqual(s.send("server", "submit", MSG), [])
            self.assertIn(("user", "server", "submit"), s.denied)

    def test_2_server_tampering(self):
        with System({"server"}) as s:
            self.assertEqual(s.send("signer", "compose", MSG), [])

    def test_3_storage_tampering(self):
        with System({"storage"}) as s:
            self.assertEqual(s.send("signer", "compose", {**MSG, "kind": "photo"}), [])

    def test_4_notifications(self):
        with System({"notify"}) as s:
            self.assertEqual(len(s.send("signer", "compose", MSG)), 1)
            self.assertIn(("notify", "screen", "show"), s.denied)

    def test_5_locked_session(self):
        with System() as s:
            s.send("guard", "lock", {"user": "bob"})
            self.assertEqual(s.send("signer", "compose", MSG), [])

    def test_6_journal(self):
        with System() as s:
            s.send("signer", "compose", MSG)
            s.send("signer", "compose", MSG)
            self.assertEqual(s.send("journal", "verify", {})[0]["content"], "журнал цел")
            path = s.cfg["log_file"]
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(lines[:-1])
            self.assertEqual(s.send("journal", "verify", {})[0]["content"], "журнал изменён")

    def test_7_personal_data(self):
        profile = {"uid": "alice", "phone": "+7-000"}
        for bad, by, visible in (((), "alice", 1), ((), "bob", 0), ({"users"}, "alice", 0)):
            with System(bad) as s:
                s.send("pdn", "save_profile", profile)
                self.assertEqual(len(s.send("pdn", "get_profile", {"uid": "alice", "by": by})), visible)

    def test_admin_panel_cannot_forge(self):
        with System({"admin"}) as s:
            s.send("signer", "admin_cmd", {"admin": "admin", "block": "carol"})
            self.assertEqual(len(s.send("signer", "compose", MSG)), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
