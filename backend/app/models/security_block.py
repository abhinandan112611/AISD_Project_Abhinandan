"""Account lockouts and IP blocks (persisted so they survive restarts)."""

from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    ForeignKey,
    Index
)
from sqlalchemy.sql import func

from app.database import Base


BLOCK_TYPE_ACCOUNT = "account"
BLOCK_TYPE_IP = "ip"

SOURCE_AUTOMATIC = "automatic"
SOURCE_MANUAL = "manual"


class SecurityBlock(Base):
    __tablename__ = "security_blocks"

    id = Column(Integer, primary_key=True, index=True)

    # "account" (value = username) or "ip" (value = IP address)
    block_type = Column(String(20), nullable=False)
    value = Column(String(100), nullable=False)

    reason = Column(Text, nullable=False)

    # "automatic" or "manual"
    source = Column(String(20), nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

    # NULL = never expires (manual blocks only)
    expires_at = Column(DateTime(timezone=True), nullable=True)

    unblocked_at = Column(DateTime(timezone=True), nullable=True)

    unblocked_by = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=True
    )

    created_by = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=True
    )

    __table_args__ = (
        Index("ix_security_blocks_type_value", "block_type", "value"),
    )
