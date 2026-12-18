"""Command-line entry point for the desktop application."""

from __future__ import annotations

import argparse
import os
import shutil
import tempfile
from pathlib import Path

from .core import MessengerCore
from .ui import Launcher


def default_data_dir() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    elif os.sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "CyberImmuneMessenger"


def run_demo() -> None:
    """Run a small normal-flow demo in an isolated temporary directory."""
    demo_dir = Path(tempfile.mkdtemp(prefix="cyberimmune-demo-"))
    core: MessengerCore | None = None
    try:
        print("Демо использует временный локальный каталог:", demo_dir)
        core = MessengerCore.create(demo_dir, "Demo-Master-Password-2026")
        core.bootstrap_admin("alice", "Alice-Password-2026")
        alice = core.login("alice", "Alice-Password-2026")
        core.create_user(alice["session"], "bob", "Bob-Password-2026")
        chat = core.create_chat(alice["session"], "personal", ["bob"])
        result = core.send_text(alice["session"], chat["chat_id"], "Привет, Боб! Это тестовое сообщение.")
        print("Обычная отправка:", result)
        bob = core.login("bob", "Bob-Password-2026")
        history = core.fetch_history(bob["session"], chat["chat_id"])
        print("История Боба:", history["messages"])
        print("Проверка журнала:", core.verify_journal()["message"])
    finally:
        if core:
            core.close()
        shutil.rmtree(demo_dir, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Кибериммунный мессенджер — локальный учебный прототип")
    parser.add_argument("--data-dir", type=Path, default=default_data_dir(), help="Каталог локальных данных")
    parser.add_argument("--demo", action="store_true", help="Запустить нормальную консольную демонстрацию")
    args = parser.parse_args()

    if args.demo:
        run_demo()
        return

    Launcher(args.data_dir).run()
