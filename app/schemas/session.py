from datetime import datetime
from typing import Optional
from uuid import UUID
from pydantic import BaseModel, ConfigDict, Field


class SessionRead(BaseModel):
    """A live login session (the current refresh token of a rotation chain)."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID = Field(..., description="Session id (refresh token `jti`)")
    issued_at: Optional[datetime] = None
    last_used_at: Optional[datetime] = None
    expires_at: datetime
    ip: Optional[str] = None
    user_agent: Optional[str] = None
    current: bool = Field(False, description="True for the session that made this request (cookie clients)")
