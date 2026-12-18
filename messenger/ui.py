"""Tkinter desktop interface for the local educational messenger."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from typing import Any

from .core import MessengerCore
from .errors import MessengerError


class Launcher:
    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self.core: MessengerCore | None = None
        self.root = tk.Tk()
        self.root.title("Кибериммунный мессенджер — учебный прототип")
        self.root.geometry("560x470")
        self.root.minsize(500, 430)
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self._style()
        if MessengerCore.is_initialized(self.data_dir):
            self.show_unlock()
        else:
            self.show_setup()

    def _style(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Title.TLabel", font=("Segoe UI", 18, "bold"))
        style.configure("Hint.TLabel", foreground="#5b6573")
        style.configure("Primary.TButton", padding=(12, 7))
        style.configure("Treeview", rowheight=27)

    def _clear(self):
        for child in self.root.winfo_children():
            child.destroy()

    def _card(self, title: str, subtitle: str):
        frame = ttk.Frame(self.root, padding=28)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text=title, style="Title.TLabel").pack(anchor="w", pady=(0, 8))
        ttk.Label(frame, text=subtitle, style="Hint.TLabel", wraplength=480).pack(anchor="w", pady=(0, 22))
        return frame

    def show_setup(self):
        self._clear()
        frame = self._card(
            "Первичная настройка",
            "Создайте зашифрованное хранилище ключей и первую учётную запись администратора. "
            "Мастер-пароль хранилища и пароль пользователя — разные пароли.",
        )
        fields = {}
        for label, key, show in [
            ("Мастер-пароль хранилища (не менее 10 символов)", "master", "•"),
            ("Повтор мастер-пароля", "master2", "•"),
            ("Имя администратора (латиница)", "username", ""),
            ("Пароль администратора (не менее 8 символов)", "password", "•"),
            ("Повтор пароля администратора", "password2", "•"),
        ]:
            ttk.Label(frame, text=label).pack(anchor="w")
            entry = ttk.Entry(frame, show=show, width=48)
            entry.pack(fill="x", pady=(3, 10))
            fields[key] = entry
        fields["master"].focus_set()

        def create():
            master, master2 = fields["master"].get(), fields["master2"].get()
            username, password, password2 = fields["username"].get().strip(), fields["password"].get(), fields["password2"].get()
            if master != master2 or password != password2:
                messagebox.showerror("Проверка данных", "Пароли в парах не совпадают.", parent=self.root)
                return
            database_existed = (self.data_dir / "messenger.sqlite3").exists()
            try:
                self.core = MessengerCore.create(self.data_dir, master)
                self.core.bootstrap_admin(username, password)
            except Exception as exc:
                if self.core:
                    self.core.close()
                    self.core = None
                # The setup screen is shown only when no vault exists. Remove the
                # newly-created incomplete vault so the user can correct a typo
                # and retry first-run setup without manually deleting files.
                (self.data_dir / "vault.json").unlink(missing_ok=True)
                if not database_existed:
                    for suffix in ("", "-wal", "-shm"):
                        (self.data_dir / f"messenger.sqlite3{suffix}").unlink(missing_ok=True)
                if not database_existed:
                    shutil.rmtree(self.data_dir / "attachments", ignore_errors=True)
                    shutil.rmtree(self.data_dir / "temp", ignore_errors=True)
                messagebox.showerror("Не удалось создать проект", str(exc), parent=self.root)
                return
            messagebox.showinfo("Готово", "Хранилище создано. Теперь войдите под администратором.", parent=self.root)
            self.show_login()

        ttk.Button(frame, text="Создать хранилище и администратора", style="Primary.TButton", command=create).pack(anchor="e", pady=(8, 0))

    def show_unlock(self):
        self._clear()
        frame = self._card(
            "Разблокировка хранилища",
            "Введите мастер-пароль, чтобы открыть зашифрованные ключи и локальные данные мессенджера.",
        )
        ttk.Label(frame, text="Мастер-пароль хранилища").pack(anchor="w")
        entry = ttk.Entry(frame, show="•", width=48)
        entry.pack(fill="x", pady=(4, 16))
        entry.focus_set()

        def unlock():
            try:
                self.core = MessengerCore.unlock(self.data_dir, entry.get())
            except Exception as exc:
                messagebox.showerror("Не удалось открыть хранилище", str(exc), parent=self.root)
                return
            self.show_login()

        entry.bind("<Return>", lambda _event: unlock())
        ttk.Button(frame, text="Разблокировать", style="Primary.TButton", command=unlock).pack(anchor="e")

    def show_login(self):
        self._clear()
        if self.core is None:
            messagebox.showerror("Ошибка", "Хранилище не открыто.", parent=self.root)
            self.show_unlock()
            return
        frame = self._card(
            "Вход в мессенджер",
            "Это локальный учебный прототип. Учётные записи и чаты хранятся на этом компьютере.",
        )
        ttk.Label(frame, text="Имя пользователя").pack(anchor="w")
        username = ttk.Entry(frame, width=48)
        username.pack(fill="x", pady=(3, 12))
        ttk.Label(frame, text="Пароль пользователя").pack(anchor="w")
        password = ttk.Entry(frame, show="•", width=48)
        password.pack(fill="x", pady=(3, 16))
        username.focus_set()

        def login():
            try:
                session = self.core.login(username.get().strip(), password.get())
            except Exception as exc:
                messagebox.showerror("Ошибка входа", str(exc), parent=self.root)
                return
            self.root.geometry("1280x820")
            self.root.minsize(1040, 680)
            self.show_messenger(session)

        password.bind("<Return>", lambda _event: login())
        ttk.Button(frame, text="Войти", style="Primary.TButton", command=login).pack(anchor="e")

    def show_messenger(self, session: dict[str, Any]):
        self._clear()
        MessengerWindow(self.root, self.core, session, self.show_login, self.close)

    def close(self):
        if self.core:
            try:
                self.core.close()
            except Exception:
                pass
        self.root.destroy()

    def run(self):
        self.root.mainloop()


class MessengerWindow(ttk.Frame):
    def __init__(self, root, core: MessengerCore, session: dict[str, Any], on_logout, on_close):
        super().__init__(root, padding=12)
        self.root = root
        self.core = core
        self.session = session
        self.on_logout = on_logout
        self.on_close = on_close
        self.current_chat_id: str | None = None
        self.chats: list[dict[str, Any]] = []
        self.messages: list[dict[str, Any]] = []
        self.attachments: list[dict[str, Any]] = []
        self._prompted_unread: set[tuple[str, int]] = set()
        self._build()
        self.core.notification_callback = self._on_notification
        self.refresh_chats()
        self.pack(fill="both", expand=True)

    @property
    def user_id(self):
        return self.session["user_id"]

    def _build(self):
        top = ttk.Frame(self)
        top.pack(fill="x", pady=(0, 10))
        ttk.Label(top, text="Кибериммунный мессенджер", style="Title.TLabel").pack(side="left")
        ttk.Label(top, text=f"{self.session['username']} · {self.session['role']}", foreground="#52606d").pack(side="left", padx=22)
        ttk.Button(top, text="Выйти из аккаунта", command=self.logout).pack(side="right")

        self.status_var = tk.StringVar(value="Локальный режим · сеть и удалённые устройства не используются")
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True)
        self.chat_tab = ttk.Frame(self.notebook, padding=8)
        self.profile_tab = ttk.Frame(self.notebook, padding=12)
        self.security_tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(self.chat_tab, text="Чаты")
        self.notebook.add(self.profile_tab, text="Профиль")
        self.notebook.add(self.security_tab, text="Безопасность")
        if self.session["role"] == "admin":
            self.admin_tab = ttk.Frame(self.notebook, padding=12)
            self.notebook.add(self.admin_tab, text="Администрирование")
            self._build_admin()
        self._build_chats()
        self._build_profile()
        self._build_security()

        ttk.Label(self, textvariable=self.status_var, style="Hint.TLabel").pack(fill="x", pady=(8, 0))

    def _build_chats(self):
        pane = ttk.Panedwindow(self.chat_tab, orient="horizontal")
        pane.pack(fill="both", expand=True)
        left = ttk.Frame(pane, width=270)
        right = ttk.Frame(pane)
        pane.add(left, weight=1)
        pane.add(right, weight=4)
        ttk.Label(left, text="Ваши чаты", font=("Segoe UI", 12, "bold")).pack(anchor="w", pady=(0, 7))
        self.chat_list = tk.Listbox(left, height=20, activestyle="dotbox", font=("Segoe UI", 10))
        self.chat_list.pack(fill="both", expand=True)
        self.chat_list.bind("<<ListboxSelect>>", self._on_chat_select)
        self.chat_list.bind("<Double-Button-1>", self._on_chat_select)
        buttons = ttk.Frame(left)
        buttons.pack(fill="x", pady=(8, 0))
        ttk.Button(buttons, text="Новый чат", command=self.new_chat).pack(fill="x", pady=2)
        ttk.Button(buttons, text="Обновить список", command=self.refresh_chats).pack(fill="x", pady=2)

        right.columnconfigure(0, weight=1)
        right.rowconfigure(1, weight=1)
        self.chat_title = ttk.Label(right, text="Выберите чат", font=("Segoe UI", 13, "bold"))
        self.chat_title.grid(row=0, column=0, sticky="w", pady=(0, 6))
        self.message_text = ScrolledText(right, wrap="word", height=18, font=("Segoe UI", 10), state="disabled")
        self.message_text.grid(row=1, column=0, sticky="nsew")
        self.message_text.tag_configure("sender", foreground="#1f4e79", font=("Segoe UI", 10, "bold"))
        self.message_text.tag_configure("meta", foreground="#7a8491", font=("Segoe UI", 8))
        self.message_text.tag_configure("attachment", foreground="#7a4f00", font=("Segoe UI", 10, "underline"))

        attachment_frame = ttk.LabelFrame(right, text="Вложения в истории", padding=(8, 5))
        attachment_frame.grid(row=2, column=0, sticky="ew", pady=(7, 0))
        attachment_frame.columnconfigure(0, weight=1)
        self.attachment_list = tk.Listbox(attachment_frame, height=3, activestyle="dotbox", font=("Segoe UI", 9))
        self.attachment_list.grid(row=0, column=0, sticky="ew")
        self.attachment_list.bind("<Double-Button-1>", lambda _event: self.open_selected_attachment())
        ttk.Button(attachment_frame, text="Открыть выбранное", command=self.open_selected_attachment).grid(
            row=0, column=1, padx=(8, 0), sticky="ns"
        )

        ttk.Label(right, text="Сообщение").grid(row=3, column=0, sticky="w", pady=(10, 3))
        self.composer = tk.Text(right, height=4, wrap="word", font=("Segoe UI", 10))
        self.composer.grid(row=4, column=0, sticky="ew")
        action_bar = ttk.Frame(right)
        action_bar.grid(row=5, column=0, sticky="ew", pady=(7, 0))
        ttk.Button(action_bar, text="Прикрепить файл", command=self.attach_file).pack(side="left")
        ttk.Button(action_bar, text="Отправить", style="Primary.TButton", command=self.send_text).pack(side="right")

    def _build_profile(self):
        ttk.Label(self.profile_tab, text="Персональные данные", font=("Segoe UI", 13, "bold")).pack(anchor="w", pady=(0, 8))
        ttk.Label(self.profile_tab, text="Email").pack(anchor="w")
        self.email_var = tk.StringVar()
        ttk.Entry(self.profile_tab, textvariable=self.email_var, width=55).pack(anchor="w", pady=(3, 12))
        ttk.Label(self.profile_tab, text="Телефон").pack(anchor="w")
        self.phone_var = tk.StringVar()
        ttk.Entry(self.profile_tab, textvariable=self.phone_var, width=55).pack(anchor="w", pady=(3, 12))
        ttk.Button(self.profile_tab, text="Сохранить профиль", command=self.save_profile).pack(anchor="w")
        ttk.Label(
            self.profile_tab,
            text="Email и телефон шифруются отдельно от записей пользователей в БД.",
            style="Hint.TLabel",
        ).pack(anchor="w", pady=(18, 0))
        self.load_profile()

    def _build_security(self):
        ttk.Label(self.security_tab, text="Проверка целостности журнала", font=("Segoe UI", 13, "bold")).pack(anchor="w")
        ttk.Button(self.security_tab, text="Проверить HMAC-журнал", command=self.verify_journal).pack(anchor="w", pady=8)
        self.journal_status = tk.StringVar(value="Проверка ещё не выполнялась.")
        ttk.Label(self.security_tab, textvariable=self.journal_status, wraplength=800).pack(anchor="w", pady=(0, 12))
        ttk.Label(self.security_tab, text="Последние события", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        self.journal_text = ScrolledText(self.security_tab, height=16, wrap="word", state="disabled", font=("Consolas", 9))
        self.journal_text.pack(fill="both", expand=True, pady=(4, 0))
        ttk.Label(
            self.security_tab,
            text="Монитор безопасности использует Default Deny: отсутствующие в политике связи блокируются.",
            style="Hint.TLabel",
        ).pack(anchor="w", pady=(8, 0))

    def _build_admin(self):
        ttk.Label(self.admin_tab, text="Управление учётными записями", font=("Segoe UI", 13, "bold")).pack(anchor="w")
        columns = ("username", "role", "status")
        self.users_tree = ttk.Treeview(self.admin_tab, columns=columns, show="headings", height=9)
        for column, title in zip(columns, ("Пользователь", "Роль", "Статус")):
            self.users_tree.heading(column, text=title)
        self.users_tree.column("username", width=220)
        self.users_tree.column("role", width=120)
        self.users_tree.column("status", width=120)
        self.users_tree.pack(fill="x", pady=(8, 8))
        self.users_tree.bind("<<TreeviewSelect>>", self._admin_selection)
        self._admin_user_map: dict[str, str] = {}
        controls = ttk.LabelFrame(self.admin_tab, text="Создать пользователя", padding=10)
        controls.pack(fill="x", pady=(5, 12))
        self.new_username = tk.StringVar()
        self.new_password = tk.StringVar()
        self.new_role = tk.StringVar(value="user")
        row = ttk.Frame(controls)
        row.pack(fill="x")
        ttk.Label(row, text="Имя").pack(side="left")
        ttk.Entry(row, textvariable=self.new_username, width=20).pack(side="left", padx=(5, 14))
        ttk.Label(row, text="Пароль").pack(side="left")
        ttk.Entry(row, textvariable=self.new_password, show="•", width=20).pack(side="left", padx=5)
        ttk.Combobox(row, textvariable=self.new_role, values=("user", "admin"), width=10, state="readonly").pack(side="left", padx=8)
        ttk.Button(row, text="Создать", command=self.create_user).pack(side="left")
        action = ttk.Frame(self.admin_tab)
        action.pack(fill="x")
        ttk.Button(action, text="Заблокировать выбранного", command=lambda: self.set_selected_status("blocked")).pack(side="left")
        ttk.Button(action, text="Разблокировать выбранного", command=lambda: self.set_selected_status("active")).pack(side="left", padx=6)
        ttk.Button(action, text="Обновить", command=self.refresh_users).pack(side="right")
        self.refresh_users()

    def _on_notification(self, notification: dict[str, Any]):
        if notification.get("recipient_id") == self.user_id:
            self.status_var.set(
                f"Новое уведомление: {notification['count']} непрочитанных сообщений. "
                "Содержимое не передавалось сервису уведомлений."
            )
            self.refresh_chats()
            self._ask_open_chat(notification.get("chat_id"), notification.get("count", 0))

    def _ask_open_chat(self, chat_id: str | None, unread: int):
        if not chat_id or unread <= 0 or self.current_chat_id == chat_id:
            return
        chat = next((item for item in self.chats if item["chat_id"] == chat_id), None)
        if not chat:
            return
        marker = (chat_id, int(unread))
        if marker in self._prompted_unread:
            return
        self._prompted_unread.add(marker)
        should_open = messagebox.askyesno(
            "Новое сообщение",
            f"В чате «{chat['title']}» непрочитанных сообщений: {unread}.\n\nОткрыть историю?",
            parent=self.root,
        )
        if should_open:
            index = next((i for i, item in enumerate(self.chats) if item["chat_id"] == chat_id), None)
            if index is not None:
                self.chat_list.selection_clear(0, tk.END)
                self.chat_list.selection_set(index)
                self.chat_list.see(index)
                self.current_chat_id = chat_id
                self.load_history()

    def refresh_chats(self):
        try:
            self.chats = self.core.list_chats(self.session["session"])
        except Exception as exc:
            self.status_var.set(str(exc))
            return
        self.chat_list.delete(0, tk.END)
        selected = None
        for index, chat in enumerate(self.chats):
            unread = f" · непрочитано: {chat['unread']}" if chat["unread"] else ""
            prefix = "[Группа] " if chat["chat_type"] == "group" else ""
            self.chat_list.insert(tk.END, f"{prefix}{chat['title']}{unread}")
            if chat["chat_id"] == self.current_chat_id:
                selected = index
        if selected is not None:
            self.chat_list.selection_set(selected)
        for chat in self.chats:
            if chat["unread"] > 0 and chat["chat_id"] != self.current_chat_id:
                marker = (chat["chat_id"], int(chat["unread"]))
                if marker not in self._prompted_unread:
                    self.root.after_idle(lambda item=chat: self._ask_open_chat(item["chat_id"], item["unread"]))
                    break

    def _on_chat_select(self, _event=None):
        selection = self.chat_list.curselection()
        if not selection:
            return
        chat = self.chats[selection[0]]
        self.current_chat_id = chat["chat_id"]
        self.load_history()

    def load_history(self):
        if not self.current_chat_id:
            return
        try:
            response = self.core.fetch_history(self.session["session"], self.current_chat_id)
        except Exception as exc:
            messagebox.showerror("Не удалось открыть чат", str(exc), parent=self.root)
            return
        self.messages = response["messages"]
        self.attachments = [message for message in self.messages if message["kind"] != "text"]
        title = next((c["title"] for c in self.chats if c["chat_id"] == self.current_chat_id), "Чат")
        self.chat_title.configure(text=title)
        self.message_text.configure(state="normal")
        self.message_text.delete("1.0", tk.END)
        self.attachment_list.delete(0, tk.END)
        for message in self.messages:
            self.message_text.insert(tk.END, f"{message['sender']}  ", "sender")
            self.message_text.insert(tk.END, f"{message['created_at']}\n", "meta")
            if message["kind"] == "text":
                self.message_text.insert(tk.END, message["content"] + "\n\n")
            else:
                kind_label = {"photo": "Фото", "video": "Видео", "voice": "Голосовой файл"}.get(message["kind"], "Вложение")
                self.message_text.insert(
                    tk.END, f"[{kind_label}] {message['file_name']}\n\n", "attachment"
                )
        for attachment in self.attachments:
            kind_label = {"photo": "Фото", "video": "Видео", "voice": "Голос"}.get(attachment["kind"], "Файл")
            self.attachment_list.insert(
                tk.END, f"{kind_label}: {attachment['file_name']} — {attachment['sender']} — {attachment['created_at']}"
            )
        self.message_text.configure(state="disabled")
        try:
            self.core.mark_read(self.session["session"], self.current_chat_id)
        except Exception as exc:
            self.status_var.set(f"История открыта, но отметка прочтения не обновлена: {exc}")
        self.refresh_chats()

    def send_text(self):
        if not self.current_chat_id:
            messagebox.showwarning("Нет чата", "Сначала выберите чат.", parent=self.root)
            return
        text = self.composer.get("1.0", tk.END).strip()
        if not text:
            return
        try:
            result = self.core.send_text(self.session["session"], self.current_chat_id, text)
            if not result.get("accepted"):
                messagebox.showerror("Сообщение отклонено", result.get("reason", "Проверка безопасности не пройдена."), parent=self.root)
                return
            self.composer.delete("1.0", tk.END)
            self.status_var.set("Сообщение прошло проверку и сохранено.")
            self.load_history()
        except Exception as exc:
            messagebox.showerror("Не удалось отправить сообщение", str(exc), parent=self.root)

    def attach_file(self):
        if not self.current_chat_id:
            messagebox.showwarning("Нет чата", "Сначала выберите чат.", parent=self.root)
            return
        file_path = filedialog.askopenfilename(
            parent=self.root,
            title="Выберите подготовленный медиафайл",
            filetypes=[
                ("Медиафайлы", "*.jpg *.jpeg *.png *.gif *.webp *.bmp *.mp4 *.mov *.avi *.mkv *.mp3 *.wav *.ogg *.m4a *.flac"),
                ("Все файлы", "*.*"),
            ],
        )
        if not file_path:
            return
        try:
            result = self.core.send_attachment(self.session["session"], self.current_chat_id, file_path)
            if not result.get("accepted"):
                messagebox.showerror("Вложение отклонено", result.get("reason", "Проверка безопасности не пройдена."), parent=self.root)
                return
            self.status_var.set("Вложение зашифровано, подписано и прошло проверку целостности.")
            self.load_history()
        except Exception as exc:
            messagebox.showerror("Не удалось отправить файл", str(exc), parent=self.root)

    def open_selected_attachment(self):
        if not self.current_chat_id:
            return
        selection = self.attachment_list.curselection()
        if not selection:
            messagebox.showinfo(
                "Вложение не выбрано", "Выберите файл в списке вложений и нажмите «Открыть выбранное».",
                parent=self.root,
            )
            return
        index = selection[0]
        if index >= len(self.attachments):
            return
        attachment = self.attachments[index]
        path = Path(attachment["content"])
        if not path.exists():
            messagebox.showerror(
                "Файл не найден", "Временная расшифрованная копия отсутствует. Обновите историю чата.",
                parent=self.root,
            )
            return
        try:
            if os.name == "nt":
                os.startfile(path)  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(path)])
            else:
                subprocess.Popen(["xdg-open", str(path)])
        except Exception as exc:
            messagebox.showerror("Не удалось открыть файл", str(exc), parent=self.root)

    def new_chat(self):
        dialog = tk.Toplevel(self.root)
        dialog.title("Создать чат")
        dialog.geometry("440x330")
        dialog.transient(self.root)
        dialog.grab_set()
        frame = ttk.Frame(dialog, padding=16)
        frame.pack(fill="both", expand=True)
        chat_type = tk.StringVar(value="personal")
        ttk.Label(frame, text="Тип чата").pack(anchor="w")
        ttk.Radiobutton(frame, text="Личный", value="personal", variable=chat_type).pack(anchor="w")
        ttk.Radiobutton(frame, text="Групповой", value="group", variable=chat_type).pack(anchor="w")
        ttk.Label(frame, text="Имена участников (через запятую, без вашего имени)").pack(anchor="w", pady=(12, 3))
        participants = ttk.Entry(frame)
        participants.pack(fill="x")
        ttk.Label(frame, text="Название группы (только для группового чата)").pack(anchor="w", pady=(12, 3))
        title = ttk.Entry(frame)
        title.pack(fill="x")

        def create():
            names = [name.strip() for name in participants.get().split(",") if name.strip()]
            try:
                result = self.core.create_chat(
                    self.session["session"], chat_type.get(), names, title.get().strip()
                )
                self.refresh_chats()
                for i, chat in enumerate(self.chats):
                    if chat["chat_id"] == result["chat_id"]:
                        self.chat_list.selection_clear(0, tk.END)
                        self.chat_list.selection_set(i)
                        self._on_chat_select()
                        break
                dialog.destroy()
            except Exception as exc:
                messagebox.showerror("Не удалось создать чат", str(exc), parent=dialog)

        ttk.Button(frame, text="Создать", command=create).pack(anchor="e", pady=(18, 0))

    def load_profile(self):
        try:
            profile = self.core.get_profile(self.session["session"])
            self.email_var.set(profile.get("email", ""))
            self.phone_var.set(profile.get("phone", ""))
        except Exception as exc:
            self.status_var.set(f"Профиль не загружен: {exc}")

    def save_profile(self):
        try:
            self.core.save_profile(self.session["session"], self.email_var.get(), self.phone_var.get())
            messagebox.showinfo("Профиль", "Персональные данные сохранены в зашифрованном виде.", parent=self.root)
        except Exception as exc:
            messagebox.showerror("Профиль", str(exc), parent=self.root)

    def verify_journal(self):
        result = self.core.verify_journal()
        self.journal_status.set(f"{result['message']}. Проверено записей: {result['checked']}.")
        self.journal_text.configure(state="normal")
        self.journal_text.delete("1.0", tk.END)
        for event in result["events"]:
            self.journal_text.insert(tk.END, f"{event['time']} | {event['actor']} | {event['action']} | {event['details']}\n")
        self.journal_text.configure(state="disabled")

    def refresh_users(self):
        if not hasattr(self, "users_tree"):
            return
        for item in self.users_tree.get_children():
            self.users_tree.delete(item)
        self._admin_user_map.clear()
        try:
            users = self.core.list_users(self.session["session"])
            for user in users:
                iid = self.users_tree.insert("", tk.END, values=(user["username"], user["role"], user["status"]))
                self._admin_user_map[iid] = user["user_id"]
        except Exception as exc:
            messagebox.showerror("Администрирование", str(exc), parent=self.root)

    def _admin_selection(self, _event=None):
        return self.users_tree.selection()

    def create_user(self):
        try:
            result = self.core.create_user(
                self.session["session"], self.new_username.get().strip(),
                self.new_password.get(), self.new_role.get(),
            )
            self.new_username.set("")
            self.new_password.set("")
            messagebox.showinfo("Пользователь создан", f"Создана учётная запись {result['username']}.", parent=self.root)
            self.refresh_users()
        except Exception as exc:
            messagebox.showerror("Не удалось создать пользователя", str(exc), parent=self.root)

    def set_selected_status(self, status: str):
        selection = self.users_tree.selection()
        if not selection:
            messagebox.showwarning("Не выбран пользователь", "Выберите пользователя в таблице.", parent=self.root)
            return
        user_id = self._admin_user_map[selection[0]]
        try:
            result = self.core.set_user_status(self.session["session"], user_id, status)
            messagebox.showinfo("Статус обновлён", f"{result['username']}: {status}.", parent=self.root)
            self.refresh_users()
        except Exception as exc:
            messagebox.showerror("Не удалось изменить статус", str(exc), parent=self.root)

    def logout(self):
        try:
            self.core.logout(self.session["session"])
        except Exception:
            pass
        self.core.notification_callback = None
        self.on_logout()

