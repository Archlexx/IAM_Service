from datetime import datetime, timezone, timedelta
import base64
import json
import pytest
import jwt
from jwt import InvalidTokenError

from app.core.security import (
    create_user_access_token,
    create_client_access_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.core.keys import get_keyring
from app.core.config import settings


def _sign(claims: dict, headers: dict | None = None) -> str:
    """Sign arbitrary claims with the active key (to craft edge-case tokens)."""

    keyring = get_keyring()
    return jwt.encode(
        claims,
        keyring.active.private_key,
        algorithm=keyring.algorithm,
        headers={"kid": keyring.active.kid, **(headers or {})},
    )


def _valid_claims(**overrides) -> dict:
    now = datetime.now(timezone.utc)
    claims = {
        "iss": settings.JWT_ISSUER,
        "aud": settings.token_audiences,
        "sub": "u",
        "type": "user",
        "permissions": [],
        "is_superuser": False,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
        "jti": "7f1d1f49-0c8a-4d36-9a49-0a3c3b3a1f00",
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


def test_create_and_decode_user_token_fields():
    """Creating a user access token and decoding it should preserve all fields."""

    pair = create_user_access_token(
        subject="123", permissions=["a", "b"], is_superuser=True, expires_minutes=5, require_password_change=False
    )

    payload = decode_token(pair.access_token)

    assert payload.sub == "123"
    assert payload.type == "user"
    assert payload.permissions == ["a", "b"]
    assert payload.iss == settings.JWT_ISSUER
    assert settings.JWT_AUDIENCE in payload.aud

    header = jwt.get_unverified_header(pair.access_token)
    assert header["alg"] == settings.JWT_ALGORITHM
    assert header["kid"] == get_keyring().active.kid

    assert payload.is_superuser is True
    assert payload.jti == pair.jti

    # iat < exp and exp reasonable
    now_ts = int(datetime.now(timezone.utc).timestamp())
    assert payload.iat <= now_ts + 5 * 60
    assert payload.exp > payload.iat
    assert payload.require_password_change is False


def test_create_and_decode_client_token():
    """Creating a client access token and decoding it should preserve all fields."""

    pair = create_client_access_token(subject="client-1", permissions=["x"], expires_minutes=10)
    payload = decode_token(pair.access_token)

    assert payload.sub == "client-1"
    assert payload.type == "client"
    assert payload.is_superuser is False


def test_jti_uniqueness_between_tokens():
    """Verify each created token should have a unique jti."""

    # Create two tokens for the same subject and ensure jti differs

    t1 = create_user_access_token(subject="1", expires_minutes=5)
    t2 = create_user_access_token(subject="1", expires_minutes=5)

    assert t1.jti != t2.jti


def test_decode_expired_token_raises():
    """Decoding an expired token (beyond the leeway) should raise."""

    now = datetime.now(timezone.utc)
    token = _sign(
        _valid_claims(
            iat=int((now - timedelta(hours=1)).timestamp()),
            exp=int((now - timedelta(minutes=30)).timestamp()),
        )
    )

    with pytest.raises(jwt.ExpiredSignatureError):
        decode_token(token)


def test_invalid_signature_detection():
    """Tampering with a token should cause signature verification to fail."""

    pair = create_user_access_token(subject="123", expires_minutes=5)

    # Tamper token by corrupting the signature part explicitly
    parts = pair.access_token.split(".")
    assert len(parts) == 3
    header, payload, signature = parts
    tampered_signature = "invalid-signature"  # guaranteed not to match
    tampered = ".".join([header, payload, tampered_signature])

    with pytest.raises(InvalidTokenError):
        decode_token(tampered)


def test_privilege_escalation_by_editing_claims_is_rejected():
    """Re-encoding the payload with is_superuser=true keeps the old signature, which must not verify."""

    pair = create_user_access_token(subject="123", expires_minutes=5)
    header, payload, signature = pair.access_token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["is_superuser"] = True
    forged_payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()

    with pytest.raises(InvalidTokenError):
        decode_token(".".join([header, forged_payload, signature]))


@pytest.mark.parametrize(
    "overrides, error",
    [
        ({"iss": "https://evil.example"}, jwt.InvalidIssuerError),
        ({"aud": ["some-other-api"]}, jwt.InvalidAudienceError),
        ({"aud": None}, jwt.MissingRequiredClaimError),
        ({"iss": None}, jwt.MissingRequiredClaimError),
        ({"jti": None}, jwt.MissingRequiredClaimError),
    ],
)
def test_issuer_audience_and_required_claims_are_enforced(overrides, error):
    """Correctly signed tokens are still rejected when iss/aud are wrong or claims are missing."""

    with pytest.raises(error):
        decode_token(_sign(_valid_claims(**overrides)))


def test_unknown_kid_is_rejected():
    """A kid that is not in the key ring must not fall back to any other key."""

    with pytest.raises(InvalidTokenError, match="unknown key"):
        decode_token(_sign(_valid_claims(), headers={"kid": "not-a-real-key"}))


def test_unsigned_alg_none_token_is_rejected():
    """alg=none tokens must never be accepted."""

    token = jwt.encode(_valid_claims(), None, algorithm="none", headers={"kid": get_keyring().active.kid})

    with pytest.raises(InvalidTokenError):
        decode_token(token)


def test_algorithm_confusion_with_public_key_as_hmac_secret_is_rejected():
    """Classic RS/ES -> HS256 confusion: signing with the public key bytes as an HMAC secret must fail."""

    keyring = get_keyring()
    if keyring.active.is_symmetric:
        pytest.skip("Only relevant for asymmetric algorithms")

    from cryptography.hazmat.primitives import serialization

    public_pem = keyring.active.public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    # PyJWT refuses to use a PEM as an HMAC key, so build the signature by hand
    import hmac as _hmac
    import hashlib

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    header = b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": keyring.active.kid}).encode())
    payload = b64(json.dumps(_valid_claims()).encode())
    signature = b64(_hmac.new(public_pem, f"{header}.{payload}".encode(), hashlib.sha256).digest())

    with pytest.raises(InvalidTokenError):
        decode_token(f"{header}.{payload}.{signature}")


def test_legacy_argon2_hashes_still_verify():
    """Hashes produced before the passlib -> pwdlib migration (standard PHC argon2id strings) keep working."""

    from argon2 import PasswordHasher

    legacy_hash = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4).hash("LegacyPass1!")
    assert legacy_hash.startswith("$argon2id$")
    assert verify_password("LegacyPass1!", legacy_hash)
    assert not verify_password("WrongPass1!", legacy_hash)


def test_unknown_hash_format_does_not_verify():
    """Garbage in the hash column must fail closed instead of raising."""

    assert verify_password("whatever", "not-a-hash") is False
    assert hash_password("Another1!").startswith("$argon2id$")
