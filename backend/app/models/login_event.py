"""Login attempt history (every attempt, including rejected ones)."""

from sqlalchemy import (
    Column,
    Integer,
    String,
    Boolean,
    DateTime,
    ForeignKey
)
from sqlalchemy.sql import func

from app.database import Base


OUTCOME_SUCCESS = "success"
OUTCOME_FAILED = "failed"
OUTCOME_BLOCKED = "blocked"


def _default_outcome(context):
    """Derive outcome from `success` when a caller does not set it."""
    params = context.get_current_parameters()
    return OUTCOME_SUCCESS if params.get("success") else OUTCOME_FAILED


class LoginEvent(Base):
    __tablename__ = "login_events"

    id = Column(Integer, primary_key=True, index=True)

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=True
    )

    attempted_username = Column(String(50), nullable=False, index=True)

    source_ip = Column(String(45), nullable=False, index=True)

    # True only for a successful login (kept for existing code)
    success = Column(Boolean, nullable=False)

    # "success" | "failed" | "blocked"
    outcome = Column(
        String(20),
        nullable=False,
        default=_default_outcome,
        index=True
    )

    # Error code for blocked attempts, e.g. "ACCOUNT_LOCKED"
    block_reason = Column(String(50), nullable=True)

    user_agent = Column(String(255), nullable=True)

    timestamp = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True
    )
