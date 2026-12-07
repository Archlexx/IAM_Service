import jwt
import pytest
from httpx import AsyncClient
from uuid import uuid4

from app.core.config import settings


async def _register_and_login(async_client: AsyncClient) -> dict:
    email = f"disc_{uuid4().hex[:6]}@gmail.com"
    password = "StrongPass1!"
    reg = await async_client.post(
        f"{settings.route_prefix}/auth", json={"email": email, "full_name": "Discovery User", "password": password}
    )
    assert reg.status_code == 201
    login = await async_client.post(
        f"{settings.route_prefix}/auth/login", data={"username": email, "password": password}
    )
    assert login.status_code == 200
    return login.json()


@pytest.mark.anyio
async def test_jwks_lets_a_resource_server_verify_tokens(async_client: AsyncClient, db_session):
    """A downstream API (e.g. NEXUS) can verify IAM tokens with nothing but the JWKS, issuer and its audience."""

    resp = await async_client.get("/.well-known/jwks.json")
    assert resp.status_code == 200
    assert "max-age" in resp.headers["cache-control"]
    jwks = resp.json()

    access_token = (await _register_and_login(async_client))["token"]["access_token"]
    kid = jwt.get_unverified_header(access_token)["kid"]
    jwk = next(k for k in jwks["keys"] if k["kid"] == kid)
    assert "d" not in jwk

    public_key = jwt.PyJWK(jwk).key
    for audience in settings.token_audiences:
        claims = jwt.decode(
            access_token, public_key, algorithms=[jwk["alg"]], audience=audience, issuer=settings.JWT_ISSUER
        )
        assert claims["type"] == "user"

    with pytest.raises(jwt.InvalidAudienceError):
        jwt.decode(access_token, public_key, algorithms=[jwk["alg"]], audience="unrelated-api")


@pytest.mark.anyio
async def test_authorization_server_metadata(async_client: AsyncClient):
    """RFC 8414 document points to the JWKS and token endpoint under the configured issuer."""

    resp = await async_client.get("/.well-known/oauth-authorization-server")
    assert resp.status_code == 200
    meta = resp.json()

    issuer = settings.JWT_ISSUER.rstrip("/")
    assert meta["issuer"] == settings.JWT_ISSUER
    assert meta["jwks_uri"] == f"{issuer}/.well-known/jwks.json"
    assert meta["token_endpoint"] == f"{issuer}{settings.route_prefix}/auth/token"
    assert meta["token_signing_alg_values_supported"] == [settings.JWT_ALGORITHM]


@pytest.mark.anyio
async def test_livez_does_not_depend_on_the_database(async_client: AsyncClient, monkeypatch):
    from app.services.health import HealthService

    async def boom(self):
        raise RuntimeError("database down")

    monkeypatch.setattr(HealthService, "check_readiness", boom)

    live = await async_client.get("/livez")
    assert live.status_code == 200 and live.json() == {"status": "ok"}

    ready = await async_client.get("/readyz")
    assert ready.status_code == 503
    assert ready.json()["status"] == "not_ready"


@pytest.mark.anyio
async def test_readyz_reports_ready_with_database(async_client: AsyncClient):
    resp = await async_client.get("/readyz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ready", "checks": {"database": "healthy"}}
