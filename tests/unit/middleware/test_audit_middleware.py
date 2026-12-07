import pytest

from app.core.config import settings
from app.middleware.audit import _admin_resource, _event_type, _relative_template


@pytest.mark.parametrize(
    "method, template, expected",
    [
        ("POST", "/users", "admin.users.create"),
        ("PATCH", "/users/{user_id}", "admin.users.update"),
        ("DELETE", "/users/{user_id}", "admin.users.delete"),
        ("POST", "/users/{user_id}/roles/{role_id}", "admin.users.roles.create"),
        ("DELETE", "/users/{user_id}/roles/{role_id}", "admin.users.roles.delete"),
        ("POST", "/users/{user_id}/unlock", "admin.users.unlock"),
        ("DELETE", "/users/{user_id}/sessions", "admin.users.sessions.delete"),
        ("PUT", "/users/password", "admin.users.password.update"),
        ("POST", "/roles/{role_id}/permissions/{permission_id}", "admin.roles.permissions.create"),
    ],
)
def test_event_names_follow_the_route_template(method, template, expected):
    resource = template.strip("/").split("/")[0]
    assert _event_type(resource, method, template) == expected


def test_full_and_relative_templates_are_equivalent():
    prefix = settings.route_prefix.rstrip("/")
    assert _relative_template(f"{prefix}/users/{{user_id}}") == "/users/{user_id}"
    assert _relative_template("/users/{user_id}") == "/users/{user_id}"


def test_only_admin_resources_are_audited_by_the_middleware():
    prefix = settings.route_prefix.rstrip("/")
    assert _admin_resource(f"{prefix}/users/abc") == "users"
    assert _admin_resource(f"{prefix}/clients") == "clients"
    assert _admin_resource(f"{prefix}/auth/login") is None  # audited by AuthService
    assert _admin_resource("/livez") is None
