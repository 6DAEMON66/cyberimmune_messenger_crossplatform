from monitor import System

MSG = {"from": "alice", "chat": "ab", "kind": "text", "content": "Привет, Боб!"}

if __name__ == "__main__":
    for title, bad in (("Обычная работа", ()), ("Сервер взломан", {"server"}),
                       ("Хранилище взломано", {"storage"}), ("Уведомления взломаны", {"notify"})):
        with System(bad) as s:
            shown = s.send("signer", "compose", MSG)
            print(f"\n== {title}\nНа экране: {shown}\nЗаблокировано монитором: {s.denied}")
            with open(s.cfg["log_file"], encoding="utf-8") as f:
                print("Журнал:", f.read().strip())
