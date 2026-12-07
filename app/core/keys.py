from __future__ import annotations

import logging
import os
import re
import tempfile
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import jwt
from jwt.algorithms import get_default_algorithms
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

logger = logging.getLogger(__name__)

SUPPORTED_ALGORITHMS = ("ES256", "RS256", "HS256")
DEV_KEY_ID_SUFFIX = "dev"
_KID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class KeyConfigurationError(RuntimeError):
    """Raised when signing keys are missing or inconsistent with the configuration."""


@dataclass(frozen=True)
class SigningKey:
    kid: str
    algorithm: str
    private_key: Any
    public_key: Any

    @property
    def is_symmetric(self) -> bool:
        return self.algorithm.startswith("HS")

    def to_jwk(self) -> dict:
        """Public JWK representation (never includes private material)."""

        if self.is_symmetric:
            raise KeyConfigurationError("Symmetric keys cannot be published")
        jwk = get_default_algorithms()[self.algorithm].to_jwk(self.public_key, as_dict=True)
        jwk.update({"kid": self.kid, "use": "sig", "alg": self.algorithm})
        return jwk


@dataclass(frozen=True)
class KeyRing:
    algorithm: str
    active: SigningKey
    keys: dict[str, SigningKey]

    def verification_key(self, kid: str | None) -> SigningKey:
        """Resolve the key that must verify a token given its header `kid`."""

        if kid is None:
            # Tokens issued before key ids existed (HS256) only make sense with a single key
            if len(self.keys) == 1:
                return self.active
            raise jwt.InvalidTokenError("Token header is missing 'kid'")
        key = self.keys.get(kid)
        if key is None:
            raise jwt.InvalidTokenError("Token signed with an unknown key")
        return key

    def jwks(self) -> dict:
        if self.active.is_symmetric:
            return {"keys": []}
        return {"keys": [key.to_jwk() for key in self.keys.values()]}


# region key material helpers


def generate_private_key(algorithm: str):
    """Generate a new private key suitable for `algorithm`."""

    if algorithm == "ES256":
        return ec.generate_private_key(ec.SECP256R1())
    if algorithm == "RS256":
        return rsa.generate_private_key(public_exponent=65537, key_size=3072)
    raise KeyConfigurationError(f"Cannot generate keys for {algorithm}")


def serialize_private_key(private_key) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_private_key(pem: bytes, algorithm: str, source: str):
    """Load a PEM private key and check it matches the configured algorithm."""

    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except (ValueError, TypeError) as exc:
        raise KeyConfigurationError(f"{source}: not a valid unencrypted PEM private key") from exc

    if algorithm == "ES256":
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
            raise KeyConfigurationError(f"{source}: ES256 requires an EC P-256 private key")
    elif algorithm == "RS256":
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
            raise KeyConfigurationError(f"{source}: RS256 requires an RSA private key of at least 2048 bits")
    return key


def validate_kid(kid: str) -> str:
    if not _KID_PATTERN.match(kid):
        raise KeyConfigurationError(f"Invalid key id '{kid}': use 1-64 chars from [A-Za-z0-9._-]")
    return kid


def write_key_exclusively(path: Path, pem: bytes) -> bool:
    """Create `path` with `pem` only if it does not exist yet.

    Safe when several workers start at once: the content is written to a temp file
    and hard-linked into place, so readers never observe a partially written key.
    Returns False when another process created the file first.
    """

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".pem")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(pem)
        os.chmod(tmp_name, 0o600)
        try:
            os.link(tmp_name, path)
            return True
        except FileExistsError:
            return False
        except OSError:
            # Filesystems without hard links: fall back to an exclusive create
            try:
                with open(path, "xb") as handle:
                    handle.write(pem)
                return True
            except FileExistsError:
                return False
    finally:
        os.unlink(tmp_name)


# endregion


def build_keyring(settings) -> KeyRing:
    """Build the key ring from settings. Fails fast on any misconfiguration."""

    algorithm = settings.JWT_ALGORITHM

    if algorithm == "HS256":
        kid = validate_kid(settings.JWT_ACTIVE_KEY_ID or "hs256")
        key = SigningKey(kid, algorithm, settings.JWT_SECRET_KEY, settings.JWT_SECRET_KEY)
        return KeyRing(algorithm, key, {kid: key})

    keys: dict[str, SigningKey] = {}
    keys_dir = Path(settings.JWT_KEYS_DIR) if settings.JWT_KEYS_DIR else None

    if keys_dir is not None and keys_dir.is_dir():
        for pem_path in sorted(keys_dir.glob("*.pem")):
            kid = validate_kid(pem_path.stem)
            private_key = load_private_key(pem_path.read_bytes(), algorithm, pem_path.name)
            keys[kid] = SigningKey(kid, algorithm, private_key, private_key.public_key())

    if settings.JWT_PRIVATE_KEY:
        kid = validate_kid(settings.JWT_ACTIVE_KEY_ID)
        private_key = load_private_key(settings.JWT_PRIVATE_KEY.encode(), algorithm, "JWT_PRIVATE_KEY")
        keys[kid] = SigningKey(kid, algorithm, private_key, private_key.public_key())

    if not keys:
        if not settings.JWT_AUTO_GENERATE_KEY or keys_dir is None:
            raise KeyConfigurationError(
                f"No {algorithm} signing key found in '{keys_dir}'. Run `python scripts/generate_jwt_key.py` "
                "or set JWT_AUTO_GENERATE_KEY=true for local development."
            )
        # Deterministic kid so concurrent workers converge on the same file
        kid = validate_kid(settings.JWT_ACTIVE_KEY_ID or f"{algorithm.lower()}-{DEV_KEY_ID_SUFFIX}")
        path = keys_dir / f"{kid}.pem"
        if write_key_exclusively(path, serialize_private_key(generate_private_key(algorithm))):
            logger.warning("Generated a development JWT signing key", extra={"kid": kid, "path": str(path)})
        private_key = load_private_key(path.read_bytes(), algorithm, path.name)
        keys[kid] = SigningKey(kid, algorithm, private_key, private_key.public_key())

    active_kid = settings.JWT_ACTIVE_KEY_ID
    if active_kid is None:
        if len(keys) != 1:
            raise KeyConfigurationError(
                f"Several signing keys loaded ({', '.join(sorted(keys))}); set JWT_ACTIVE_KEY_ID to pick the active one"
            )
        active_kid = next(iter(keys))
    if active_kid not in keys:
        raise KeyConfigurationError(
            f"JWT_ACTIVE_KEY_ID '{active_kid}' does not match any loaded key ({', '.join(sorted(keys))})"
        )

    return KeyRing(algorithm, keys[active_kid], keys)


@lru_cache(maxsize=1)
def get_keyring() -> KeyRing:
    from app.core.config import settings

    return build_keyring(settings)
