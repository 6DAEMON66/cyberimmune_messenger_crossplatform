"""Монитор безопасности: единственный путь обмена между доменами."""
import json, os, tempfile
from collections import deque
from multiprocessing import Pipe, Process
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from domains import DOMAINS
from policy import ALLOWED


def make_config():
    private, public = {}, {}
    for user in ("alice", "bob", "carol", "admin"):
        key = Ed25519PrivateKey.generate()
        private[user] = key.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption()).hex()
        public[user] = key.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw).hex()
    return {"private": private, "public": public, "admins": ["admin"],
            "chats": {"ab": ["alice", "bob"], "group": ["alice", "bob", "carol"]},
            "chat_key": Fernet.generate_key().decode(), "pdn_key": Fernet.generate_key().decode(),
            "log_key": os.urandom(32).hex(),
            "log_file": os.path.join(tempfile.mkdtemp(), "journal.log")}


# каждый домен получает только те секреты, которые ему нужны
NEEDS = {"signer": ["private", "chat_key"], "guard": ["public", "chat_key", "chats", "admins"],
         "pdn": ["pdn_key", "admins"], "journal": ["log_key", "log_file"]}


def worker(name, cfg, bad, conn):
    domain = DOMAINS[name](cfg, bad)
    while (raw := conn.recv_bytes()) != b"stop":
        op, data = json.loads(raw)
        conn.send_bytes(json.dumps(domain.handle(op, data)).encode())


class System:
    def __init__(self, compromised=()):
        self.cfg = make_config()
        self.denied, self.procs = [], {}
        for name in DOMAINS:
            parent, child = Pipe()
            cfg = {k: self.cfg[k] for k in NEEDS.get(name, [])}
            p = Process(target=worker, args=(name, cfg, name in compromised, child), daemon=True)
            p.start()
            self.procs[name] = (p, parent)

    def send(self, dst, op, data):
        """Действие пользователя. Возвращает то, что показано на экранах."""
        shown, queue = [], deque([("user", dst, op, data)])
        while queue:
            src, dst, op, data = queue.popleft()
            if (src, dst, op) not in ALLOWED:
                self.denied.append((src, dst, op))
            elif dst == "screen":
                shown.append(data)
            else:
                conn = self.procs[dst][1]
                conn.send_bytes(json.dumps([op, data]).encode())
                # отправитель определяется каналом, а не содержимым сообщения
                queue.extend((dst, *m) for m in json.loads(conn.recv_bytes()))
        return shown

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        for p, conn in self.procs.values():
            conn.send_bytes(b"stop")
            p.join(timeout=2)
