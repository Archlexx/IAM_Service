from datetime import datetime
from typing import Any, Dict, Optional
from uuid import UUID
from pydantic import BaseModel, ConfigDict, Field


class AuditEventCreate(BaseModel):
    event_type: str
    outcome: str
    actor_type: Optional[str] = None
    actor_id: Optional[UUID] = None
    subject_id: Optional[UUID] = None
    ip: Optional[str] = None
    user_agent: Optional[str] = None
    request_id: Optional[str] = None
    details: Optional[Dict[str, Any]] = None


class AuditEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    occurred_at: datetime
    event_type: str = Field(..., examples=["auth.login.failed"])
    outcome: str = Field(..., examples=["failure"])
    actor_type: Optional[str] = None
    actor_id: Optional[UUID] = None
    subject_id: Optional[UUID] = None
    ip: Optional[str] = None
    user_agent: Optional[str] = None
    request_id: Optional[str] = None
    details: Optional[Dict[str, Any]] = None
