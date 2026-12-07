from enum import Enum


class AccessTokenType(str, Enum):
    """Enum for access token types."""

    USER = "user"
    CLIENT = "client"


class AuditEventType(str, Enum):
    """Security audit event catalogue (`<domain>.<subject>.<verb>`)."""

    LOGIN_SUCCEEDED = "auth.login.succeeded"
    LOGIN_FAILED = "auth.login.failed"
    LOGIN_BLOCKED = "auth.login.blocked"
    ACCOUNT_LOCKED = "auth.account.locked"
    ACCOUNT_UNLOCKED = "auth.account.unlocked"
    REFRESH_REUSE_DETECTED = "auth.refresh.reuse_detected"
    LOGOUT = "auth.logout"
    LOGOUT_ALL = "auth.logout_all"
    SESSION_REVOKED = "auth.session.revoked"
    CLIENT_AUTH_SUCCEEDED = "auth.client.succeeded"
    CLIENT_AUTH_FAILED = "auth.client.failed"
    # Administrative mutations are recorded as "admin.<resource>.<create|update|delete>"


class AuditOutcome(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
