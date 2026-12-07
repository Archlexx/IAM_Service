import jwt
from pwdlib import PasswordHash
from pwdlib.exceptions import UnknownHashError
from pwdlib.hashers.argon2 import Argon2Hasher
from app.core.config import settings
from app.core.keys import get_keyring
from datetime import datetime, timedelta, timezone
from typing import Tuple
from uuid import uuid4, UUID
from typing import List
import uuid
import secrets
import hashlib
import hmac
from app.schemas.auth import TokenPair, TokenPayload
from enum import Enum
from app.core.exceptions import DomainError
from app.core.enums import AccessTokenType


# Argon2id (PHC string format): hashes created by the former passlib context verify unchanged
password_hasher = PasswordHash((Argon2Hasher(),))

# Constant-time dummy used to equalise timing when the account does not exist
_DUMMY_PASSWORD_HASH = password_hasher.hash(secrets.token_urlsafe(16))


def hash_password(password: str) -> str:
    """Hash a plain password."""

    if not password:
        raise ValueError("Password cannot be empty.")
    return password_hasher.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plain password against a hashed password"""

    if not plain_password or not hashed_password:
        raise ValueError("Passwords cannot be empty.")
    try:
        return password_hasher.verify(plain_password, hashed_password)
    except UnknownHashError:
        return False


def burn_password_check(plain_password: str) -> None:
    """Spend the same time as a real verification (mitigates account enumeration by timing)."""

    password_hasher.verify(plain_password or "-", _DUMMY_PASSWORD_HASH)


def _create_access_token(payload_extra: dict, expires_minutes: int | None = None) -> TokenPair:
    """Internal helper to create the JWT given payload extras."""

    now = datetime.now(timezone.utc)
    expire_minutes = expires_minutes or settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES

    if expire_minutes <= 0:
        raise ValueError(f"Invalid token expiration time: {expire_minutes} minutes")

    expire = now + timedelta(minutes=expire_minutes)

    jti = str(uuid.uuid4())

    # Base payload
    payload = {
        "iss": settings.JWT_ISSUER,
        "aud": settings.token_audiences,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
        "jti": jti,
    }

    payload.update(payload_extra)

    keyring = get_keyring()
    token = jwt.encode(
        payload, keyring.active.private_key, algorithm=keyring.algorithm, headers={"kid": keyring.active.kid}
    )

    return TokenPair(
        access_token=token,
        jti=jti,
        expires_in=int((expire - now).total_seconds()),
    )


def create_user_access_token(
    subject: str,
    permissions: List | None = None,
    is_superuser: bool = False,
    expires_minutes: int | None = None,
    require_password_change: bool = False,
) -> TokenPair:
    """Create an access token for a user."""

    payload_extra = {
        "sub": str(subject),
        "type": AccessTokenType.USER.value,
        "permissions": permissions or [],
        "is_superuser": is_superuser,
        "require_password_change": require_password_change,
    }

    return _create_access_token(payload_extra, expires_minutes=expires_minutes)


def create_client_access_token(
    subject: str,
    permissions: List | None = None,
    expires_minutes: int | None = None,
) -> TokenPair:
    """Create an access token for a client."""

    payload_extra = {
        "sub": str(subject),
        "type": AccessTokenType.CLIENT.value,
        "permissions": permissions or [],
        "is_superuser": False,
    }

    return _create_access_token(payload_extra, expires_minutes=expires_minutes)


def decode_token(token: str) -> TokenPayload:
    """Decode and verify a JWT access token (signature, kid, alg, iss, aud, exp).

    Raises ``jwt.InvalidTokenError`` (or a subclass such as ``jwt.ExpiredSignatureError``).
    """

    keyring = get_keyring()
    header = jwt.get_unverified_header(token)
    key = keyring.verification_key(header.get("kid"))

    payload_dict = jwt.decode(
        token,
        key.public_key,
        algorithms=[keyring.algorithm],
        audience=settings.JWT_AUDIENCE,
        issuer=settings.JWT_ISSUER,
        leeway=settings.JWT_LEEWAY_SECONDS,
        options={"require": ["exp", "iat", "sub", "jti", "iss", "aud"]},
    )

    return TokenPayload(**payload_dict)


def _hmac_sha256_hexdigest(key: str, msg: str) -> str:
    """Generate HMAC-SHA256 hexdigest."""

    return hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()


def hash_refresh_token(raw_token: str) -> str:
    """Hash a raw refresh token."""

    return _hmac_sha256_hexdigest(settings.REFRESH_TOKEN_SECRET, raw_token)


def generate_raw_refresh_token() -> Tuple[str, str]:
    """Generate a new raw refresh token and its unique identifier (JTI)."""

    raw = secrets.token_urlsafe(64)
    jti = str(uuid.uuid4())
    return raw, jti


def refresh_token_expiry_datetime(expires_days: int | None = None) -> datetime:
    """Calculate refresh token expiry datetime."""

    return datetime.now(timezone.utc) + timedelta(days=expires_days or settings.REFRESH_TOKEN_EXPIRE_DAYS)
