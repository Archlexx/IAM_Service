from abc import ABC, abstractmethod
from datetime import datetime
from typing import List, Optional
from uuid import UUID
from app.schemas.audit import AuditEventCreate, AuditEventRead


class IAuditService(ABC):

    @abstractmethod
    async def record(self, event: AuditEventCreate) -> None:
        """Persist an event in its own transaction. Never raises: auditing must not break requests."""

    @abstractmethod
    async def read_with_filters(
        self,
        event_type: Optional[str] = None,
        outcome: Optional[str] = None,
        actor_id: Optional[UUID] = None,
        subject_id: Optional[UUID] = None,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
        skip: int = 0,
        limit: int = 100,
    ) -> List[AuditEventRead]:
        """Query the audit trail, newest first."""
