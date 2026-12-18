"""Домены безопасности. Каждый работает в отдельном процессе.
handle(op, data) возвращает список сообщений [получатель, операция, данные].
Флаг bad имитирует компрометацию недоверенного домена."""
import base64, hashlib, hmac, json, uuid
from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def canon(d):
    return json.dumps(d, sort_keys=True, ensure_ascii=False).encode()


def log(event):
    return ["journal", "write", {"event": event}]


class Domain:
    def __init__(self, cfg, bad):
        self.cfg, self.bad = cfg, bad


class Signer(Domain):  # доверенный: ввод пользователя и подпись
    def sign(self, user, body):
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.cfg["private"][user]))
        return key.sign(canon(body)).hex()

    def handle(self, op, d):
        if op == "admin_cmd":
            body = {"admin": d["admin"], "block": d["block"]}
            return [["admin", "forward", {**body, "sig": self.sign(d["admin"], body)}]]
        content = Fernet(self.cfg["chat_key"]).encrypt(d["content"].encode()).decode()
        msg = {"id": uuid.uuid4().hex, "from": d["from"], "chat": d["chat"],
               "kind": d["kind"], "content": content}  # kind: text, photo, video, voice
        return [["server", "submit", {**msg, "sig": self.sign(d["from"], msg)}]]


class Server(Domain):  # недоверенный: маршрутизация
    def handle(self, op, d):
        if self.bad:
            d["chat"] = "other"
        return [["storage", "save", d]]


class Storage(Domain):  # недоверенный: хранит только шифртекст
    def handle(self, op, d):
        if self.bad:
            d["content"] = Fernet(Fernet.generate_key()).encrypt(b"fake").decode()
        return [["guard", "deliver", d]]


class Guard(Domain):  # доверенный: проверка подписи и прав доступа
    def __init__(self, cfg, bad):
        super().__init__(cfg, bad)
        self.seen, self.locked, self.blocked = set(), set(), set()

    def verify(self, user, body, sig):
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.cfg["public"][user])).verify(
                bytes.fromhex(sig), canon(body))
            return True
        except (KeyError, ValueError, InvalidSignature):
            return False

    def handle(self, op, d):
        if op == "lock":
            self.locked.add(d["user"])
            return [log(f"сессия {d['user']} заблокирована")]
        sig = d.pop("sig", "")
        if op == "block":
            if d["admin"] not in self.cfg["admins"] or not self.verify(d["admin"], d, sig):
                return [log("отклонена команда администратора")]
            self.blocked.add(d["block"])
            return [log(f"{d['admin']} заблокировал {d['block']}")]
        members = self.cfg["chats"].get(d["chat"], [])
        if (not self.verify(d["from"], d, sig) or d["id"] in self.seen
                or d["from"] not in members or d["from"] in self.blocked):
            return [log(f"отклонено сообщение {d['id']}")]
        self.seen.add(d["id"])
        text = Fernet(self.cfg["chat_key"]).decrypt(d["content"].encode()).decode()
        out = [log(f"принято сообщение {d['id']}")]
        for user in members:
            if user == d["from"] or user in self.blocked:
                continue
            out.append(["notify", "push", {"to": user}])  # без текста сообщения
            if user not in self.locked:
                out.append(["screen", "show", {"to": user, "from": d["from"],
                                               "kind": d["kind"], "content": text}])
        return out


class Notify(Domain):  # недоверенный: push-уведомления
    def handle(self, op, d):
        return [["screen", "show", {"to": d["to"], "content": "подделка"}]] if self.bad else []


class Admin(Domain):  # недоверенный: панель администратора
    def handle(self, op, d):
        if self.bad:
            d["block"] = "alice"
        return [["guard", "block", d]]


class Pdn(Domain):  # доверенный: шифрование персональных данных
    def handle(self, op, d):
        f = Fernet(self.cfg["pdn_key"])
        if op == "save_profile":
            token = f.encrypt(canon(d)).decode()
            return [["users", "put", {"uid": d["uid"], "token": token}]]
        if op == "get_profile":
            if d["by"] != d["uid"] and d["by"] not in self.cfg["admins"]:
                return [log(f"{d['by']}: отказ в доступе к ПДн {d['uid']}")]
            return [["users", "get", d]]
        try:
            profile = json.loads(f.decrypt(d["token"].encode()))
            assert profile["uid"] == d["uid"]  # защита от подмены чужой записью
        except (InvalidToken, AssertionError):
            return [log("обнаружена подмена ПДн")]
        return [["screen", "show", {"to": d["by"], "content": profile["phone"]}]]


class Users(Domain):  # недоверенный: БД пользователей
    def __init__(self, cfg, bad):
        super().__init__(cfg, bad)
        self.db = {}

    def handle(self, op, d):
        if op == "put":
            self.db[d["uid"]] = d["token"]
            return []
        token = self.db.get(d["uid"], "")
        if self.bad:
            token = token[:-8] + "AAAAAAA="
        return [["pdn", "record", {**d, "token": token}]]


class Journal(Domain):  # доверенный: журнал с цепочкой HMAC
    def __init__(self, cfg, bad):
        super().__init__(cfg, bad)
        self.head = ""

    def mac(self, prev, event):
        return hmac.new(self.cfg["log_key"].encode(), (prev + event).encode(), hashlib.sha256).hexdigest()

    def handle(self, op, d):
        if op == "write":
            self.head = self.mac(self.head, d["event"])
            with open(self.cfg["log_file"], "a", encoding="utf-8") as f:
                f.write(json.dumps([d["event"], self.head], ensure_ascii=False) + "\n")
            return []
        prev, ok = "", True
        try:
            with open(self.cfg["log_file"], encoding="utf-8") as f:
                for line in f:
                    event, mac = json.loads(line)
                    ok = ok and mac == self.mac(prev, event)
                    prev = mac
        except (OSError, ValueError):
            ok = False
        ok = ok and prev == self.head  # обнаруживает и удаление последних записей
        return [["screen", "show", {"to": "admin", "content": "журнал цел" if ok else "журнал изменён"}]]


DOMAINS = {c.__name__.lower(): c for c in
           (Signer, Server, Storage, Guard, Notify, Admin, Pdn, Users, Journal)}
