from datetime import datetime
from typing import List, Optional
from uuid import UUID
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.exceptions import RepositoryError
from app.models.audit_event import AuditEvent
from app.repositories.interfaces.audit import IAuditRepository
from app.schemas.audit import AuditEventCreate


class AuditRepository(IAuditRepository):

    async def add(self, db: AsyncSession, event: AuditEventCreate) -> None:

        try:
            db.add(AuditEvent(**event.model_dump()))
            await db.flush()

        except Exception as e:
            raise RepositoryError(f"Error writing audit event: {str(e)}") from e

    async def read_with_filters(
        self,
        db: AsyncSession,
        event_type: Optional[str] = None,
        outcome: Optional[str] = None,
        actor_id: Optional[UUID] = None,
        subject_id: Optional[UUID] = None,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
        skip: int = 0,
        limit: int = 100,
    ) -> List[AuditEvent]:

        try:
            query = select(AuditEvent)

            if event_type is not None:
                # Prefix match lets callers ask for a whole family, e.g. "auth.login"
                query = query.where(AuditEvent.event_type.startswith(event_type, autoescape=True))
            if outcome is not None:
                query = query.where(AuditEvent.outcome == outcome)
            if actor_id is not None:
                query = query.where(AuditEvent.actor_id == actor_id)
            if subject_id is not None:
                query = query.where(AuditEvent.subject_id == subject_id)
            if since is not None:
                query = query.where(AuditEvent.occurred_at >= since)
            if until is not None:
                query = query.where(AuditEvent.occurred_at < until)

            query = query.order_by(AuditEvent.occurred_at.desc(), AuditEvent.id).offset(skip).limit(limit)
            result = await db.execute(query)
            return list(result.scalars().all())

        except Exception as e:
            raise RepositoryError(f"Error reading audit events: {str(e)}") from e
