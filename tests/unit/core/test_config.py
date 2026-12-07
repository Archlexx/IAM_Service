from app.core.config import settings


def test_test_database_url_is_set():
    """TEST_DATABASE_URL should be set in test settings."""

    assert hasattr(settings, "TEST_DATABASE_URL"), "TEST_DATABASE_URL must be set for tests"
    assert isinstance(settings.TEST_DATABASE_URL, str) and settings.TEST_DATABASE_URL


def test_basic_service_settings():
    """Basic service settings should be populated."""

    assert getattr(settings, "SERVICE_NAME", None), "SERVICE_NAME must be set"
    assert getattr(settings, "SERVICE_VERSION", None), "SERVICE_VERSION must be set"
    assert getattr(settings, "route_prefix", None), "route_prefix must be set"
    assert settings.JWT_ALGORITHM in {"ES256", "RS256", "HS256"}, "JWT_ALGORITHM must be supported"
    assert settings.JWT_ISSUER, "JWT_ISSUER must be set"
    assert settings.token_audiences[0] == settings.JWT_AUDIENCE, "Own audience must come first"
    assert getattr(settings, "REFRESH_TOKEN_SECRET", None), "REFRESH_TOKEN_SECRET must be set"


def test_security_validation_rejects_weak_hs256_secret():
    """HS256 needs a long secret; misconfiguration must fail at startup."""

    import pytest
    from pydantic import ValidationError
    from app.core.config import Settings

    with pytest.raises(ValidationError):
        Settings(JWT_ALGORITHM="HS256", JWT_SECRET_KEY="short")

    with pytest.raises(ValidationError):
        Settings(JWT_ALGORITHM="none")
