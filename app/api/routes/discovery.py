from fastapi import APIRouter, Response
from app.core.config import settings
from app.core.keys import get_keyring

router = APIRouter(prefix="/.well-known", tags=["Discovery"])

_JWKS_CACHE_SECONDS = 300


@router.get(
    "/jwks.json",
    summary="JSON Web Key Set",
    description="**Public keys used to verify access tokens.** Resource servers select the key by the token `kid`.\n"
    "Retired keys stay published until every token they signed has expired.",
)
async def jwks(response: Response) -> dict:
    response.headers["Cache-Control"] = f"public, max-age={_JWKS_CACHE_SECONDS}"
    return get_keyring().jwks()


@router.get(
    "/oauth-authorization-server",
    summary="Authorization server metadata (RFC 8414)",
    description="**Discovery document.** Point resource servers here (e.g. ASP.NET `JwtBearerOptions.MetadataAddress`) "
    "to resolve the issuer and the JWKS automatically.",
)
async def authorization_server_metadata(response: Response) -> dict:
    response.headers["Cache-Control"] = f"public, max-age={_JWKS_CACHE_SECONDS}"
    base = settings.JWT_ISSUER.rstrip("/")
    return {
        "issuer": settings.JWT_ISSUER,
        "jwks_uri": f"{base}/.well-known/jwks.json",
        "token_endpoint": f"{base}{settings.route_prefix}/auth/token",
        "grant_types_supported": ["password", "client_credentials"],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
        "response_types_supported": [],
        "token_signing_alg_values_supported": [get_keyring().algorithm],
    }
