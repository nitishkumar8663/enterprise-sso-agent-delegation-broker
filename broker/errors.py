"""Error types for the broker. Every failure carries a short machine
readable code plus a plain message, so callers can tell an expired
token from a tampered one without parsing prose.
"""


class BrokerError(Exception):
    """Base error. `code` is stable; `message` is for humans."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


class TokenError(BrokerError):
    """A JWT failed verification: expired, revoked, tampered, or malformed."""


class ScopeError(BrokerError):
    """A token lacks the scope a tool call needs."""

    def __init__(self, message="insufficient scope"):
        super().__init__("insufficient_scope", message)


class AuthError(BrokerError):
    """Login, client authentication, or bearer authentication failed."""


class NotFoundError(BrokerError):
    """A named user, record, or code does not exist."""

    def __init__(self, message="not found"):
        super().__init__("not_found", message)


class SamlError(BrokerError):
    """A SAML assertion failed validation."""

    def __init__(self, code, message):
        super().__init__(code, message)
