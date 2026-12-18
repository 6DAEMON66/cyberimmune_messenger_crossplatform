class MessengerError(Exception):
    """Base application error safe to show in the UI."""


class AuthenticationError(MessengerError):
    pass


class AuthorizationError(MessengerError):
    pass


class PolicyDenied(MessengerError):
    pass


class IntegrityError(MessengerError):
    pass


class ValidationError(MessengerError):
    pass


class StorageError(MessengerError):
    pass


class VaultError(MessengerError):
    pass
