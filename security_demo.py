"""Run three independent negative-scenario demonstrations in temporary folders."""

from __future__ import annotations

import tempfile
from pathlib import Path

from messenger.core import MessengerCore

MASTER = "Demo-Master-Password-2026"
ADMIN_PASSWORD = "Alice-Password-2026"
BOB_PASSWORD = "Bob-Password-2026"


def run_case(title: str, compromised: str, attachment: bool = False) -> None:
    with tempfile.TemporaryDirectory(prefix="cyberimmune-attack-") as temp:
        data_dir = Path(temp)
        core = MessengerCore.create(data_dir, MASTER)
        try:
            core.bootstrap_admin("alice", ADMIN_PASSWORD)
            alice = core.login("alice", ADMIN_PASSWORD)
            core.create_user(alice["session"], "bob", BOB_PASSWORD)
            chat = core.create_chat(alice["session"], "personal", ["bob"])
            core.set_compromised(compromised, True)

            if attachment:
                sample = data_dir / "sample.jpg"
                # Bytes are intentionally only a demonstration payload; a real
                # user selects an existing image/video/audio file in the GUI.
                sample.write_bytes(b"\xff\xd8\xff" + b"educational-demo-bytes" * 32 + b"\xff\xd9")
                result = core.send_attachment(alice["session"], chat["chat_id"], str(sample))
            else:
                result = core.send_text(
                    alice["session"], chat["chat_id"],
                    "Проверочное сообщение для негативного сценария.",
                )

            print(f"\n=== {title} ===")
            print("Принято Guard:", result.get("accepted"))
            if result.get("reason"):
                print("Причина отказа:", result["reason"])
            relevant_denials = [
                item for item in core.monitor.denied
                if item.get("source") == "notify" or item.get("reason") == "invalid_payload_shape"
            ]
            print("Отклонённых межкомпонентных вызовов:", len(core.monitor.denied))
            if relevant_denials:
                print("В том числе попытка нарушения политики уведомлений:", relevant_denials)
            print("Журнал:", core.verify_journal()["message"])
        finally:
            core.close()


def main() -> None:
    print("Кибериммунный мессенджер — демонстрация негативных сценариев")
    print("Каждый сценарий запускается в отдельном временном каталоге; рабочие данные не затрагиваются.")
    run_case("1. Подмена метаданных сервером", "server")
    run_case("2. Подмена зашифрованного файла в хранилище", "storage", attachment=True)
    run_case("3. Попытка утечки текста через уведомления", "notify")


if __name__ == "__main__":
    main()
