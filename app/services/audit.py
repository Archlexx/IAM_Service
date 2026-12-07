import logging
from datetime import datetime
from typing import List, Optional
from uuid import UUID
from app.core.config import settings
from app.db.unit_of_work import UnitOfWorkFactory
from app.repositories.interfaces.audit import IAuditRepository
from app.schemas.audit import AuditEventCreate, AuditEventRead
from app.services.interfaces.audit import IAuditService

logger = logging.getLogger(__name__)


class AuditService(IAuditService):

    def __init__(self, audit_repo: IAuditRepository, uow_factory: UnitOfWorkFactory):

        self._audit_repo = audit_repo
        self._uow_factory = uow_factory

    async def record(self, event: AuditEventCreate) -> None:

        if not settings.AUDIT_ENABLED:
            return
        try:
            async with self._uow_factory() as db:
                await self._audit_repo.add(db, event)
        except Exception:
            logger.error("Could not persist audit event", extra={"event_type": event.event_type}, exc_info=True)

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

        async with self._uow_factory() as db:
            events = await self._audit_repo.read_with_filters(
                db,
                event_type=event_type,
                outcome=outcome,
                actor_id=actor_id,
                subject_id=subject_id,
                since=since,
                until=until,
                skip=skip,
                limit=limit,
            )
            return [AuditEventRead.model_validate(event) for event in events]
