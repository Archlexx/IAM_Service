"""Audit trail for administrative mutations.

Authentication events are recorded by AuthService inside its own transactions; this middleware covers every
state-changing call on the admin resources without coupling each service to auditing.
"""

import logging
from uuid import UUID
from fastapi import Request
from app.core.config import settings
from app.core.enums import AuditOutcome
from app.db.unit_of_work import get_uow_factory
from app.repositories.audit import AuditRepository
from app.schemas.audit import AuditEventCreate
from app.services.audit import AuditService

logger = logging.getLogger(__name__)

_ACTIONS = {"POST": "create", "PUT": "update", "PATCH": "update", "DELETE": "delete"}
_ADMIN_RESOURCES = {"users", "roles", "permissions", "clients"}


def _admin_resource(path: str) -> str | None:
    prefix = settings.route_prefix.rstrip("/") + "/"
    if not path.startswith(prefix):
        return None
    resource = path[len(prefix) :].split("/", 1)[0]
    return resource if resource in _ADMIN_RESOURCES else None


def _relative_template(route_path: str) -> str:
    """Route template relative to the API prefix ("/users/{user_id}/unlock").

    Depending on the FastAPI version, included routers expose either the full or the router-relative path.
    """

    api_prefix = settings.route_prefix.rstrip("/")
    return route_path[len(api_prefix) :] if route_path.startswith(api_prefix + "/") else route_path


def _event_type(resource: str, method: str, template: str) -> str:
    """Name the event from the route template.

    POST /users -> admin.users.create, POST /users/{id}/roles/{rid} -> admin.users.roles.create,
    POST /users/{id}/unlock -> admin.users.unlock, PUT /users/password -> admin.users.password.update
    """

    segments = [s for s in template.split("/") if s][1:]  # drop the resource itself
    literals = [s for s in segments if not s.startswith("{")]
    parts = [resource, *literals]
    # A POST whose template ends in a literal (other than the collection) is a command, not a creation
    if not (method == "POST" and segments and not segments[-1].startswith("{")):
        parts.append(_ACTIONS[method])
    return "admin." + ".".join(parts)


async def audit_middleware(request: Request, call_next):
    response = await call_next(request)

    action = _ACTIONS.get(request.method)
    resource = _admin_resource(request.url.path) if action else None
    if resource is None or not settings.AUDIT_ENABLED:
        return response

    user_id = getattr(request.state, "user_id", None)
    client_id = getattr(request.state, "client_id", None)
    if user_id is None and client_id is None:
        # Anonymous calls are rejected before doing anything; recording them would only let attackers flood the table
        return response

    route = request.scope.get("route")
    if route is None:
        # No endpoint matched (404/405): nothing was executed
        return response
    template = _relative_template(route.path)
    path_params = {key: str(value) for key, value in (request.scope.get("path_params") or {}).items()}
    subject = None
    if resource == "users" and "user_id" in path_params:
        try:
            subject = UUID(path_params["user_id"])
        except ValueError:
            subject = None

    await AuditService(AuditRepository(), get_uow_factory()).record(
        AuditEventCreate(
            event_type=_event_type(resource, request.method, template),
            outcome=(AuditOutcome.SUCCESS if response.status_code < 400 else AuditOutcome.FAILURE).value,
            actor_type="user" if user_id else "client",
            actor_id=user_id or client_id,
            subject_id=subject,
            ip=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
            request_id=getattr(request.state, "request_id", None),
            details={
                "method": request.method,
                "route": f"{settings.route_prefix.rstrip('/')}{template}",
                "status": response.status_code,
                "params": path_params,
            },
        )
    )
    return response
