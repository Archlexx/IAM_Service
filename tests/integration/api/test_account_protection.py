import pytest
from httpx import AsyncClient
from uuid import uuid4

from app.core.config import settings
from app.core.security import hash_password
from app.repositories.user import UserRepository
from app.schemas.user import UserCreateInDB

PASSWORD = "StrongPass1!"


async def _register(async_client: AsyncClient, prefix: str) -> dict:
    email = f"{prefix}_{uuid4().hex[:6]}@gmail.com"
    resp = await async_client.post(
        f"{settings.route_prefix}/auth", json={"email": email, "full_name": "Protected User", "password": PASSWORD}
    )
    assert resp.status_code == 201, resp.text
    return {"email": email, **resp.json()}


async def _login(async_client: AsyncClient, email: str, password: str = PASSWORD, user_agent: str = "pytest"):
    return await async_client.post(
        f"{settings.route_prefix}/auth/login",
        data={"username": email, "password": password},
        headers={"User-Agent": user_agent},
    )


async def _admin_headers(db_session, token_headers) -> dict:
    email = f"admin_prot_{uuid4().hex[:6]}@gmail.com"
    await UserRepository().create(
        db_session,
        UserCreateInDB(
            email=email,
            full_name="Protection Admin",
            hashed_password=hash_password(PASSWORD),
            is_active=True,
            is_superuser=True,
            require_password_change=False,
        ),
    )
    return await token_headers(email, PASSWORD)


def _bearer(login_response) -> dict:
    return {"Authorization": f"Bearer {login_response.json()['token']['access_token']}"}


# region Lockout + audit


@pytest.mark.anyio
async def test_lockout_unlock_and_audit_trail(async_client: AsyncClient, db_session, token_headers):
    """N bad passwords lock the account (429 + Retry-After), an admin unlocks it, and everything is audited."""

    user = await _register(async_client, "lock")
    max_attempts = settings.LOGIN_MAX_FAILED_ATTEMPTS

    for _ in range(max_attempts):
        assert (await _login(async_client, user["email"], "WrongPass1!")).status_code == 401

    blocked = await _login(async_client, user["email"])  # right password, still locked
    assert blocked.status_code == 429
    assert 0 < int(blocked.headers["retry-after"]) <= settings.LOGIN_LOCKOUT_MINUTES * 60 + 1
    assert blocked.json()["error_code"] == "APP.AUTH.429"

    # /auth/token (Swagger/OAuth2 form) honours the lock as well
    token_resp = await async_client.post(
        f"{settings.route_prefix}/auth/token", data={"username": user["email"], "password": PASSWORD}
    )
    assert token_resp.status_code == 429

    admin = await _admin_headers(db_session, token_headers)
    locked_view = await async_client.get(f"{settings.route_prefix}/users/{user['id']}", headers=admin)
    assert locked_view.json()["locked_until"] is not None

    unlock = await async_client.post(f"{settings.route_prefix}/users/{user['id']}/unlock", headers=admin)
    assert unlock.status_code == 204

    ok = await _login(async_client, user["email"])
    assert ok.status_code == 200
    assert ok.json()["user"]["locked_until"] is None

    events = await async_client.get(
        f"{settings.route_prefix}/audit/events", params={"subject_id": user["id"], "limit": 50}, headers=admin
    )
    assert events.status_code == 200
    types = [e["event_type"] for e in events.json()]
    assert types.count("auth.login.failed") == max_attempts
    for expected in (
        "auth.account.locked",
        "auth.login.blocked",
        "auth.account.unlocked",
        "admin.users.unlock",
        "auth.login.succeeded",
    ):
        assert expected in types, f"{expected} missing from {types}"
    assert types[0] == "auth.login.succeeded"  # newest first

    # Prefix filter returns a whole family
    logins = await async_client.get(
        f"{settings.route_prefix}/audit/events",
        params={"subject_id": user["id"], "event_type": "auth.login", "outcome": "failure"},
        headers=admin,
    )
    assert {e["event_type"] for e in logins.json()} == {"auth.login.failed", "auth.login.blocked"}


@pytest.mark.anyio
async def test_successful_login_resets_failure_counter(async_client: AsyncClient, db_session):
    user = await _register(async_client, "reset")

    for _ in range(settings.LOGIN_MAX_FAILED_ATTEMPTS - 1):
        assert (await _login(async_client, user["email"], "WrongPass1!")).status_code == 401
    assert (await _login(async_client, user["email"])).status_code == 200

    # Counter was reset: the same number of failures again does not lock the account
    for _ in range(settings.LOGIN_MAX_FAILED_ATTEMPTS - 1):
        assert (await _login(async_client, user["email"], "WrongPass1!")).status_code == 401
    assert (await _login(async_client, user["email"])).status_code == 200


@pytest.mark.anyio
async def test_audit_requires_permission(async_client: AsyncClient, db_session):
    user = await _register(async_client, "noaudit")
    login = await _login(async_client, user["email"])

    resp = await async_client.get(f"{settings.route_prefix}/audit/events", headers=_bearer(login))
    assert resp.status_code == 403


# endregion

# region Sessions


@pytest.mark.anyio
async def test_list_and_revoke_own_sessions(async_client: AsyncClient, db_session):
    user = await _register(async_client, "sess")
    laptop = await _login(async_client, user["email"], user_agent="laptop")
    phone = await _login(async_client, user["email"], user_agent="phone")
    headers = _bearer(phone)

    sessions = (await async_client.get(f"{settings.route_prefix}/auth/sessions", headers=headers)).json()
    assert [s["user_agent"] for s in sessions] == ["phone", "laptop"]
    assert all("hashed_token" not in s for s in sessions)

    laptop_id = laptop.json()["token"]["jti"]
    revoke = await async_client.delete(f"{settings.route_prefix}/auth/sessions/{laptop_id}", headers=headers)
    assert revoke.status_code == 204

    remaining = (await async_client.get(f"{settings.route_prefix}/auth/sessions", headers=headers)).json()
    assert [s["id"] for s in remaining] == [phone.json()["token"]["jti"]]

    # Revoking again, or someone else's / unknown session, is a 404 (no information leak)
    again = await async_client.delete(f"{settings.route_prefix}/auth/sessions/{laptop_id}", headers=headers)
    assert again.status_code == 404
    unknown = await async_client.delete(f"{settings.route_prefix}/auth/sessions/{uuid4()}", headers=headers)
    assert unknown.status_code == 404


@pytest.mark.anyio
async def test_admin_lists_and_revokes_user_sessions(async_client: AsyncClient, db_session, token_headers):
    user = await _register(async_client, "adm_sess")
    await _login(async_client, user["email"])
    await _login(async_client, user["email"])
    admin = await _admin_headers(db_session, token_headers)

    listed = await async_client.get(f"{settings.route_prefix}/users/{user['id']}/sessions", headers=admin)
    assert listed.status_code == 200 and len(listed.json()) == 2

    revoke_all = await async_client.delete(f"{settings.route_prefix}/users/{user['id']}/sessions", headers=admin)
    assert revoke_all.status_code == 204

    listed = await async_client.get(f"{settings.route_prefix}/users/{user['id']}/sessions", headers=admin)
    assert listed.json() == []


@pytest.mark.anyio
async def test_refresh_token_reuse_revokes_the_whole_family(async_client: AsyncClient, db_session):
    """Replaying a rotated refresh token must kill every session, and that revocation must persist."""

    user = await _register(async_client, "reuse")
    first = (await _login(async_client, user["email"])).json()["token"]

    rotated = await async_client.post(
        f"{settings.route_prefix}/auth/refresh", json={"refresh_token": first["refresh_token"]}
    )
    assert rotated.status_code == 200
    second = rotated.json()["token"]

    replay = await async_client.post(
        f"{settings.route_prefix}/auth/refresh", json={"refresh_token": first["refresh_token"]}
    )
    assert replay.status_code == 400

    # The legitimately rotated token was revoked too (previously this was rolled back with the error)
    after = await async_client.post(
        f"{settings.route_prefix}/auth/refresh", json={"refresh_token": second["refresh_token"]}
    )
    assert after.status_code == 400


# endregion

# region Registration and cookie policy


@pytest.mark.anyio
async def test_self_registration_can_be_disabled(async_client: AsyncClient, monkeypatch):
    monkeypatch.setattr(settings, "ALLOW_SELF_REGISTRATION", False)

    resp = await async_client.post(
        f"{settings.route_prefix}/auth",
        json={"email": f"closed_{uuid4().hex[:6]}@gmail.com", "full_name": "Closed Signup", "password": PASSWORD},
    )
    assert resp.status_code == 403


@pytest.mark.anyio
async def test_email_domain_restriction_toggle(async_client: AsyncClient, monkeypatch):
    payload = {"email": f"corp_{uuid4().hex[:6]}@company.io", "full_name": "Corporate User", "password": PASSWORD}

    restricted = await async_client.post(f"{settings.route_prefix}/auth", json=payload)
    assert restricted.status_code == 400

    monkeypatch.setattr(settings, "EMAIL_DOMAIN_RESTRICTION", False)
    allowed = await async_client.post(f"{settings.route_prefix}/auth", json=payload)
    assert allowed.status_code == 201


@pytest.mark.anyio
async def test_cookie_only_mode_and_cookie_scope(async_client: AsyncClient, db_session, monkeypatch):
    user = await _register(async_client, "cookie")
    monkeypatch.setattr(settings, "REFRESH_TOKEN_IN_BODY", False)

    login = await _login(async_client, user["email"])
    assert login.status_code == 200
    assert login.json()["token"]["refresh_token"] is None
    assert login.json()["token"]["jti"]

    set_cookie = login.headers["set-cookie"]
    assert set_cookie.startswith("refresh=")
    assert f"Path={settings.route_prefix}/auth" in set_cookie
    assert "HttpOnly" in set_cookie

    logout = await async_client.post(
        f"{settings.route_prefix}/auth/logout",
        json={"refresh_token": "ignored"},
        headers={**_bearer(login), "Cookie": set_cookie.split(";", 1)[0]},
    )
    assert logout.status_code == 204
    cleared = logout.headers["set-cookie"]
    assert cleared.startswith("refresh=") and "Max-Age=0" in cleared
    assert f"Path={settings.route_prefix}/auth" in cleared


# endregion
