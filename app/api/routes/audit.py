from datetime import datetime
from typing import List, Optional
from uuid import UUID
from fastapi import APIRouter, Depends, Query, status
from app.core.permissions import requires_permission
from app.core.permissions_loader import Permissions
from app.dependencies.services import get_audit_service
from app.schemas.audit import AuditEventRead
from app.services.interfaces.audit import IAuditService

router = APIRouter(prefix="/audit", tags=["Audit"])


@router.get(
    "/events",
    response_model=List[AuditEventRead],
    status_code=status.HTTP_200_OK,
    summary="Query the security audit trail",
    description="**Security events, newest first.**\n"
    "- `event_type`: Exact type or prefix (`auth.login`, `admin.users`).\n"
    "- `outcome`: `success` or `failure`.\n"
    "- `actor_id` / `subject_id`: Who acted / who was affected.\n"
    "- `since` / `until`: ISO-8601 time window (`until` exclusive).",
    response_description="Audit events matching the filters",
)
async def read_audit_events(
    event_type: Optional[str] = Query(None, max_length=64, description="Exact event type or prefix"),
    outcome: Optional[str] = Query(None, pattern="^(success|failure)$"),
    actor_id: Optional[UUID] = Query(None),
    subject_id: Optional[UUID] = Query(None),
    since: Optional[datetime] = Query(None),
    until: Optional[datetime] = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    audit_service: IAuditService = Depends(get_audit_service),
    _: object = requires_permission(Permissions.AUDIT_READ),
) -> List[AuditEventRead]:
    return await audit_service.read_with_filters(
        event_type=event_type,
        outcome=outcome,
        actor_id=actor_id,
        subject_id=subject_id,
        since=since,
        until=until,
        skip=skip,
        limit=limit,
    )
