from typing import Optional
from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from functools import lru_cache


class Settings(BaseSettings):
    """Application configuration settings. Loads from environment variables or .env file"""

    # ------------Service Config------------

    SERVICE_NAME: str
    """Name of the Service"""

    SERVICE_VERSION: str
    """Version of the Service, used in the OpenAPI docs (Swagger, ReDoc) and **ROUTES**"""

    @property
    def route_prefix(self) -> str:
        """Returns **API Route** prefix using the configured service version"""

        try:

            v = float(self.SERVICE_VERSION)
            if v.is_integer():
                v = int(v)

        except Exception:
            v = self.SERVICE_VERSION

        return f"/api/v{v}"

    SERVICE_DESCRIPTION: str
    """Description of the Service, used in the OpenAPI docs (Swagger, ReDoc) """

    SERVICE_LICENSE: str
    """License of the Service, used in the OpenAPI docs (Swagger, ReDoc) """

    SERVICE_PERMISSIONS_PATH: str
    """Path to permissions_map.json file, to load permissions definitions and for seeding it into the database"""

    CORS_ORIGINS: list[str]
    """List of allowed CORS origins"""

    DEBUG: bool = False
    """Enable or disable debug mode logging"""

    # ------------DDBB Config------------

    DATABASE_URL: str
    """Database connection URL"""

    TEST_DATABASE_URL: str
    """Test database connection URL, used only for testing"""

    # ------------Superuser Config------------

    CREATE_SUPERUSER_ON_STARTUP: bool = False
    """Flag to create a superuser on startup"""

    SUPERUSER_EMAIL: str
    """Email of the superuser"""

    SUPERUSER_PASSWORD: str
    """Password of the superuser, will be used only for the initial login and must be changed afterwards"""

    SUPERUSER_NAME: str
    """Name of the superuser"""

    # ------------Business Rules Config------------

    BUSINESS_RULES_PATH: str
    """Path to business_rules.json file, to load business rules definitions used in user services"""

    # ------------Logging Config------------

    # Logging config
    LOGGING_CONFIG_PATH: str
    """Path to logging configuration file (YAML format)"""

    LOG_PRIVACY_LEVEL: str = "standard"
    """Logging privacy level: none, standard, strict"""

    # ------------Token and Security Config------------

    JWT_ALGORITHM: str = "ES256"
    """Algorithm used to sign access tokens: ES256 (recommended), RS256 or HS256 (legacy, no JWKS)"""

    JWT_SECRET_KEY: Optional[str] = None
    """HMAC secret, only used when JWT_ALGORITHM=HS256 (min. 32 chars)"""

    JWT_KEYS_DIR: Optional[str] = "keys/jwt"
    """Directory with PEM private keys named `<kid>.pem`. Every key is published in the JWKS"""

    JWT_PRIVATE_KEY: Optional[str] = None
    """Inline PEM private key (e.g. from a Kubernetes Secret). Requires JWT_ACTIVE_KEY_ID"""

    JWT_ACTIVE_KEY_ID: Optional[str] = None
    """`kid` of the key that signs new tokens. Optional when exactly one key is loaded"""

    JWT_AUTO_GENERATE_KEY: bool = False
    """Generate a signing key into JWT_KEYS_DIR when none exists. Local development only"""

    JWT_ISSUER: str = "http://localhost:8000"
    """`iss` claim. Public base URL of this service; discovery URLs are derived from it"""

    JWT_AUDIENCE: str = "iam-service"
    """`aud` value this service requires on incoming tokens (always included in issued tokens)"""

    JWT_EXTRA_AUDIENCES: list[str] = []
    """Additional `aud` values for downstream resource servers (e.g. ["nexus-api"])"""

    JWT_LEEWAY_SECONDS: int = 30
    """Clock skew tolerated when validating exp/iat"""

    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int
    """Expiration time for JWT access tokens in minutes"""

    REFRESH_TOKEN_SECRET: str
    """Secret key used to sign refresh tokens"""

    REFRESH_TOKEN_EXPIRE_DAYS: int
    """Expiration time for refresh tokens in days"""

    REFRESH_TOKEN_IN_BODY: bool = True
    """Return the refresh token in JSON bodies. Disable for browser clients that rely only on the HttpOnly cookie"""

    # ------------Account Protection Config------------

    ALLOW_SELF_REGISTRATION: bool = True
    """Expose public sign-up (POST /auth). Disable for internal deployments where admins create users"""

    EMAIL_DOMAIN_RESTRICTION: bool = True
    """Enforce business_rules.json email_policy.valid_domains. Disable to accept any domain"""

    LOGIN_MAX_FAILED_ATTEMPTS: int = 5
    """Consecutive failed passwords before the account is temporarily locked (0 disables lockout)"""

    LOGIN_LOCKOUT_MINUTES: int = 15
    """Duration of the temporary lock"""

    AUDIT_ENABLED: bool = True
    """Persist security audit events (logins, lockouts, admin mutations)"""

    # ------------Environment Config------------

    ENVIRONMENT: str = "production"
    """Application environment (e.g., development, production)"""

    @property
    def is_development(self):
        """Returns True if the environment is set to development, used for limitate the routes to send the refresh cookie"""
        return self.ENVIRONMENT == "development"

    @property
    def token_audiences(self) -> list[str]:
        """Audiences stamped on issued tokens: this service first, then downstream resource servers"""
        return list(dict.fromkeys([self.JWT_AUDIENCE, *self.JWT_EXTRA_AUDIENCES]))

    @field_validator("JWT_ALGORITHM")
    @classmethod
    def _validate_algorithm(cls, value: str) -> str:
        value = value.strip().upper()
        if value not in {"ES256", "RS256", "HS256"}:
            raise ValueError("JWT_ALGORITHM must be one of ES256, RS256, HS256")
        return value

    @model_validator(mode="after")
    def _validate_security(self) -> "Settings":
        if self.JWT_ALGORITHM == "HS256" and len(self.JWT_SECRET_KEY or "") < 32:
            raise ValueError("JWT_ALGORITHM=HS256 requires JWT_SECRET_KEY with at least 32 characters")
        if self.JWT_PRIVATE_KEY and not self.JWT_ACTIVE_KEY_ID:
            raise ValueError("JWT_PRIVATE_KEY requires JWT_ACTIVE_KEY_ID")
        if self.LOGIN_MAX_FAILED_ATTEMPTS < 0 or self.LOGIN_LOCKOUT_MINUTES < 1:
            raise ValueError("LOGIN_MAX_FAILED_ATTEMPTS must be >= 0 and LOGIN_LOCKOUT_MINUTES >= 1")
        return self

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


@lru_cache()
def get_settings():
    return Settings()


settings = get_settings()
