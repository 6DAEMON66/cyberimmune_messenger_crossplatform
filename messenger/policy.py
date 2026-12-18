"""Default-deny inter-component policy for the 12-component architecture."""

ALLOWED_CALLS = {
    # Component 1 — client UI
    ("ui", "guard", "bootstrap_admin"),
    ("ui", "guard", "admin_list_users"),
    ("ui", "guard", "login"),
    ("ui", "guard", "logout"),
    ("ui", "guard", "create_chat"),
    ("ui", "guard", "list_chats"),
    ("ui", "guard", "fetch_history"),
    ("ui", "guard", "mark_read"),
    ("ui", "signer", "prepare_text"),
    ("ui", "signer", "prepare_attachment"),
    ("ui", "admin_panel", "create_user"),
    ("ui", "admin_panel", "set_user_status"),
    ("ui", "pii", "save_profile"),
    ("ui", "pii", "get_profile"),
    ("ui", "journal", "verify"),

    # Component 2 — trusted input and signing
    ("signer", "message_server", "submit_message"),
    ("signer", "guard", "authorize_send"),
    ("signer", "guard", "create_identity"),

    # Component 3 — message server
    ("message_server", "storage", "save_message"),

    # Component 4 — encrypted storage
    ("storage", "database", "insert_message"),
    ("storage", "guard", "validate_delivery"),
    ("storage", "database", "get_message"),
    ("storage", "database", "list_messages"),
    ("storage", "database", "get_chat_members"),

    # Component 5 — signature/access guard
    ("guard", "database", "count_users"),
    ("guard", "database", "insert_user"),
    ("guard", "database", "get_user_by_username"),
    ("guard", "database", "get_user_by_id"),
    ("guard", "database", "get_user_by_username"),
    ("guard", "database", "list_users"),
    ("guard", "database", "update_user_status"),
    ("guard", "database", "insert_chat"),
    ("guard", "database", "insert_member"),
    ("guard", "database", "get_chat"),
    ("guard", "database", "get_chat_members"),
    ("guard", "database", "list_chats_for_user"),
    ("guard", "database", "list_messages"),
    ("guard", "database", "get_message"),
    ("guard", "database", "get_attachment"),
    ("guard", "database", "get_receipt"),
    ("guard", "database", "set_receipt"),
    ("guard", "database", "list_memberships"),
    ("guard", "signer", "new_identity"),
    ("guard", "signer", "new_chat_key"),
    ("guard", "signer", "sign_admin_command"),
    ("guard", "storage", "read_blob"),
    ("guard", "database", "update_profile"),
    ("guard", "journal", "append"),
    ("guard", "notify", "push"),
    ("guard", "output", "render_text"),
    ("guard", "output", "render_attachment"),

    # Component 6 — notification service can only send counters to UI
    ("notify", "ui", "push_count"),

    # Component 7 — admin panel delegates all authority checks to the guard
    ("admin_panel", "guard", "admin_create_user"),
    ("admin_panel", "guard", "admin_set_user_status"),

    # Component 8 — PII protection
    ("pii", "guard", "authorize_pii"),
    ("pii", "guard", "update_profile_cipher"),
    ("pii", "database", "update_profile"),
    ("pii", "database", "get_profile"),

    # Component 9 — database is a data service, never a policy authority
    # Its outgoing calls are deliberately empty.

    # Component 10 — journal verification is read-only for the UI
    # Journal writes are initiated only by guard/monitor.

    # Component 12 — monitor records denials as audit events
    ("security_monitor", "journal", "append"),
}

# Extra keys are disallowed on sensitive messages. This is how the notification
# component is prevented from smuggling message content to the client.
PAYLOAD_KEYS = {
    ("notify", "ui", "push_count"): {"recipient_id", "chat_id", "count"},
}

REQUIRED_KEYS = {
    ("notify", "ui", "push_count"): {"recipient_id", "chat_id", "count"},
}
