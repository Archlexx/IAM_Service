from abc import ABC, abstractmethod
from datetime import datetime
from typing import List, Optional
from uuid import UUID
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.audit_event import AuditEvent
from app.schemas.audit import AuditEventCreate


class IAuditRepository(ABC):

    @abstractmethod
    async def add(self, db: AsyncSession, event: AuditEventCreate) -> None:
        """Append an audit event to the current transaction."""

    @abstractmethod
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
        """Audit events matching the filters, newest first."""
