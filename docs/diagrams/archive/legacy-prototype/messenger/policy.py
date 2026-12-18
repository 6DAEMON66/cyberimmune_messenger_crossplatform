"""Политика безопасности: разрешено только то, что перечислено (default deny)."""
ALLOWED = {
    ("user", "signer", "compose"), ("user", "signer", "admin_cmd"),
    ("user", "pdn", "save_profile"), ("user", "pdn", "get_profile"),
    ("user", "guard", "lock"), ("user", "journal", "verify"),
    ("signer", "server", "submit"), ("server", "storage", "save"),
    ("storage", "guard", "deliver"), ("signer", "admin", "forward"),
    ("admin", "guard", "block"), ("guard", "screen", "show"),
    ("guard", "notify", "push"), ("guard", "journal", "write"),
    ("pdn", "users", "put"), ("pdn", "users", "get"),
    ("users", "pdn", "record"), ("pdn", "screen", "show"),
    ("pdn", "journal", "write"), ("journal", "screen", "show"),
}
