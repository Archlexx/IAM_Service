from types import SimpleNamespace

import jwt
import pytest

from app.core.keys import (
    KeyConfigurationError,
    build_keyring,
    generate_private_key,
    serialize_private_key,
    write_key_exclusively,
)


def _settings(tmp_path, **overrides):
    base = dict(
        JWT_ALGORITHM="ES256",
        JWT_SECRET_KEY=None,
        JWT_KEYS_DIR=str(tmp_path),
        JWT_PRIVATE_KEY=None,
        JWT_ACTIVE_KEY_ID=None,
        JWT_AUTO_GENERATE_KEY=False,
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def _write_key(directory, kid: str, algorithm: str = "ES256"):
    pem = serialize_private_key(generate_private_key(algorithm))
    assert write_key_exclusively(directory / f"{kid}.pem", pem)
    return pem


def _sign(keyring, claims=None):
    return jwt.encode(
        claims or {"sub": "x"},
        keyring.active.private_key,
        algorithm=keyring.algorithm,
        headers={"kid": keyring.active.kid},
    )


def _verify(keyring, token):
    kid = jwt.get_unverified_header(token).get("kid")
    return jwt.decode(token, keyring.verification_key(kid).public_key, algorithms=[keyring.algorithm])


def test_missing_keys_fail_fast(tmp_path):
    with pytest.raises(KeyConfigurationError, match="generate_jwt_key"):
        build_keyring(_settings(tmp_path))


def test_auto_generate_creates_a_stable_dev_key(tmp_path):
    first = build_keyring(_settings(tmp_path, JWT_AUTO_GENERATE_KEY=True))
    second = build_keyring(_settings(tmp_path, JWT_AUTO_GENERATE_KEY=True))

    assert first.active.kid == "es256-dev"
    assert (tmp_path / "es256-dev.pem").exists()
    # A second worker/restart reuses the same key instead of generating another one
    assert _verify(second, _sign(first)) == {"sub": "x"}


def test_single_key_becomes_active_without_configuration(tmp_path):
    _write_key(tmp_path, "k1")
    keyring = build_keyring(_settings(tmp_path))
    assert keyring.active.kid == "k1"


def test_several_keys_require_an_explicit_active_kid(tmp_path):
    _write_key(tmp_path, "k1")
    _write_key(tmp_path, "k2")

    with pytest.raises(KeyConfigurationError, match="JWT_ACTIVE_KEY_ID"):
        build_keyring(_settings(tmp_path))

    with pytest.raises(KeyConfigurationError, match="does not match"):
        build_keyring(_settings(tmp_path, JWT_ACTIVE_KEY_ID="k3"))


def test_rotation_keeps_old_tokens_valid(tmp_path):
    _write_key(tmp_path, "old")
    before = build_keyring(_settings(tmp_path))
    token_signed_by_old_key = _sign(before)

    # Rotate: add a new key and make it active
    _write_key(tmp_path, "new")
    after = build_keyring(_settings(tmp_path, JWT_ACTIVE_KEY_ID="new"))

    assert jwt.get_unverified_header(_sign(after))["kid"] == "new"
    assert _verify(after, token_signed_by_old_key) == {"sub": "x"}
    assert {k["kid"] for k in after.jwks()["keys"]} == {"old", "new"}


def test_jwks_exposes_only_public_material(tmp_path):
    _write_key(tmp_path, "ec1")
    jwks = build_keyring(_settings(tmp_path)).jwks()

    (jwk,) = jwks["keys"]
    assert jwk["kid"] == "ec1" and jwk["alg"] == "ES256" and jwk["use"] == "sig"
    assert jwk["kty"] == "EC" and jwk["crv"] == "P-256"
    assert "d" not in jwk  # private scalar


def test_rs256_keys_are_supported(tmp_path):
    _write_key(tmp_path, "rsa1", "RS256")
    keyring = build_keyring(_settings(tmp_path, JWT_ALGORITHM="RS256"))

    (jwk,) = keyring.jwks()["keys"]
    assert jwk["kty"] == "RSA" and "d" not in jwk and "p" not in jwk
    assert _verify(keyring, _sign(keyring)) == {"sub": "x"}


def test_key_type_must_match_algorithm(tmp_path):
    _write_key(tmp_path, "rsa1", "RS256")
    with pytest.raises(KeyConfigurationError, match="P-256"):
        build_keyring(_settings(tmp_path, JWT_ALGORITHM="ES256"))


def test_invalid_pem_is_reported_with_its_file(tmp_path):
    (tmp_path / "broken.pem").write_text("not a key")
    with pytest.raises(KeyConfigurationError, match="broken.pem"):
        build_keyring(_settings(tmp_path))


def test_inline_private_key(tmp_path):
    pem = serialize_private_key(generate_private_key("ES256")).decode()
    keyring = build_keyring(_settings(tmp_path / "missing", JWT_PRIVATE_KEY=pem, JWT_ACTIVE_KEY_ID="from-secret"))
    assert keyring.active.kid == "from-secret"


def test_hs256_has_no_public_keys(tmp_path):
    keyring = build_keyring(_settings(tmp_path, JWT_ALGORITHM="HS256", JWT_SECRET_KEY="s" * 40))

    assert keyring.jwks() == {"keys": []}
    # Legacy HS256 tokens without kid are still accepted when there is a single key
    legacy = jwt.encode({"sub": "x"}, "s" * 40, algorithm="HS256")
    assert jwt.decode(legacy, keyring.verification_key(None).public_key, algorithms=["HS256"]) == {"sub": "x"}


def test_missing_kid_is_rejected_when_several_keys_exist(tmp_path):
    _write_key(tmp_path, "k1")
    _write_key(tmp_path, "k2")
    keyring = build_keyring(_settings(tmp_path, JWT_ACTIVE_KEY_ID="k2"))

    with pytest.raises(jwt.InvalidTokenError, match="kid"):
        keyring.verification_key(None)


def test_write_key_exclusively_never_overwrites(tmp_path):
    path = tmp_path / "k.pem"
    assert write_key_exclusively(path, b"first")
    assert not write_key_exclusively(path, b"second")
    assert path.read_bytes() == b"first"
    assert [p.name for p in tmp_path.iterdir()] == ["k.pem"]  # no temp files left behind


def test_invalid_kid_file_names_are_rejected(tmp_path):
    _write_key(tmp_path, "ok")
    (tmp_path / "bad kid!.pem").write_bytes((tmp_path / "ok.pem").read_bytes())
    with pytest.raises(KeyConfigurationError, match="Invalid key id"):
        build_keyring(_settings(tmp_path))
