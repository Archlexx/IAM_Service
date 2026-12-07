from sqlalchemy import Column, DateTime, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.sql import func
import uuid

from app.db.base import Base


class AuditEvent(Base):
    """Append-only security audit trail.

    No foreign keys on purpose: events must outlive the users/clients they mention.
    """

    __tablename__ = "audit_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    occurred_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now(), index=True)
    event_type = Column(String(64), nullable=False, index=True)
    outcome = Column(String(16), nullable=False)
    actor_type = Column(String(16), nullable=True)
    actor_id = Column(UUID(as_uuid=True), nullable=True, index=True)
    subject_id = Column(UUID(as_uuid=True), nullable=True, index=True)
    ip = Column(String(45), nullable=True)
    user_agent = Column(Text, nullable=True)
    request_id = Column(String(64), nullable=True)
    details = Column(JSONB, nullable=True)

    __table_args__ = (Index("ix_audit_events_type_occurred", "event_type", "occurred_at"),)

    def __repr__(self):
        return f"<AuditEvent {self.event_type} outcome={self.outcome} at={self.occurred_at}>"
