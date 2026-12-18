"""Central reference monitor implementing the Default Deny policy.

Every inter-component call is routed through this class. Components receive a
fixed-identity port; they cannot choose or spoof their source component name.
This is logical isolation inside one local Python process, not an OS sandbox.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .errors import PolicyDenied
from .policy import ALLOWED_CALLS, PAYLOAD_KEYS, REQUIRED_KEYS


@dataclass(frozen=True)
class _Port:
    component: str
    _seal: object


class SecurityMonitor:
    def __init__(self) -> None:
        self._seal = object()
        self._handlers: dict[str, Any] = {}
        self._ports: dict[str, _Port] = {}
        self.denied: list[dict[str, Any]] = []
        self._journal_ready = False
        self._recording_denial = False

    def register(self, component: str, handler: Any) -> _Port:
        if component in self._handlers:
            raise ValueError(f"Component already registered: {component}")
        self._handlers[component] = handler
        port = _Port(component, self._seal)
        self._ports[component] = port
        if hasattr(handler, "bind"):
            handler.bind(self, port)
        return port

    def port(self, component: str) -> _Port:
        return self._ports[component]

    def enable_journal_denials(self) -> None:
        self._journal_ready = True

    def call(self, port: _Port, target: str, operation: str, payload: dict[str, Any] | None = None) -> Any:
        payload = payload or {}
        if not isinstance(port, _Port) or port._seal is not self._seal:
            raise PolicyDenied("Вызов отклонён: неизвестная идентичность компонента.")
        source = port.component
        triplet = (source, target, operation)
        if triplet not in ALLOWED_CALLS:
            self._deny(source, target, operation, "interaction_not_in_policy")
            raise PolicyDenied(f"Default Deny: {source} -> {target}.{operation}")
        allowed_keys = PAYLOAD_KEYS.get(triplet)
        required_keys = REQUIRED_KEYS.get(triplet, set())
        if allowed_keys is not None:
            keys = set(payload)
            if not required_keys.issubset(keys) or not keys.issubset(allowed_keys):
                self._deny(source, target, operation, "invalid_payload_shape")
                raise PolicyDenied("Вызов отклонён: состав данных не соответствует политике безопасности.")
        handler = self._handlers.get(target)
        if handler is None:
            self._deny(source, target, operation, "unknown_component")
            raise PolicyDenied(f"Компонент {target} не зарегистрирован.")
        try:
            return handler.handle(operation, payload)
        except PolicyDenied:
            raise

    def _deny(self, source: str, target: str, operation: str, reason: str) -> None:
        record = {
            "source": source,
            "target": target,
            "operation": operation,
            "reason": reason,
        }
        self.denied.append(record)
        if self._journal_ready and not self._recording_denial:
            self._recording_denial = True
            try:
                self.call(
                    self._ports["security_monitor"],
                    "journal",
                    "append",
                    {"actor": "security_monitor", "action": "interaction_denied", "details": record},
                )
            except Exception:
                # A denial must remain a denial even if audit storage is unavailable.
                pass
            finally:
                self._recording_denial = False
