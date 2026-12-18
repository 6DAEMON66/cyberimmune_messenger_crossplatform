"""HMAC-chained audit journal (HLA component 10)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crypto import canonical_json


class JournalDomain:
    def __init__(self, path: Path, vault):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.vault = vault

    def _mac(self, previous: str, record: dict[str, Any]) -> str:
        key = bytes.fromhex(self.vault.get("journal_key"))
        payload = previous.encode("ascii") + b"|" + canonical_json(record)
        return hmac.new(key, payload, hashlib.sha256).hexdigest()

    def handle(self, operation: str, data: dict[str, Any]) -> Any:
        if operation == "append":
            record = {
                "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "actor": str(data.get("actor", "system"))[:80],
                "action": str(data.get("action", "event"))[:100],
                "details": data.get("details", {}),
            }
            previous = str(self.vault.get("journal_head", ""))
            mac = self._mac(previous, record)
            entry = {"record": record, "previous": previous, "mac": mac}
            with self.path.open("a", encoding="utf-8") as file:
                file.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
                file.flush()
                os.fsync(file.fileno())
            self.vault.data["journal_head"] = mac
            self.vault.save()
            return {"ok": True, "mac": mac}

        if operation == "verify":
            previous = ""
            checked = 0
            events: list[dict[str, Any]] = []
            ok = True
            if self.path.exists():
                try:
                    with self.path.open("r", encoding="utf-8") as file:
                        for line in file:
                            if not line.strip():
                                continue
                            entry = json.loads(line)
                            record = entry["record"]
                            expected = self._mac(previous, record)
                            if entry.get("previous") != previous or not hmac.compare_digest(
                                str(entry.get("mac", "")), expected
                            ):
                                ok = False
                                break
                            previous = expected
                            checked += 1
                            events.append(record)
                except (OSError, ValueError, KeyError, TypeError):
                    ok = False
            elif self.vault.get("journal_head", ""):
                ok = False
            if previous != self.vault.get("journal_head", ""):
                ok = False
            return {
                "ok": ok,
                "checked": checked,
                "head": previous,
                "message": "Журнал цел" if ok else "Обнаружено изменение или удаление записей журнала",
                "events": events[-100:],
            }

        raise ValueError(f"Unknown journal operation: {operation}")
