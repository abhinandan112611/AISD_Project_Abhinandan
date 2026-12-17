"""
Create, query and lift account lockouts and IP blocks (table security_blocks).

A block is *active* when it has not been unblocked and has not expired
(expires_at NULL means it never expires).
"""

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.models.security_block import (
    SecurityBlock,
    BLOCK_TYPE_ACCOUNT,
    BLOCK_TYPE_IP,
)


logger = logging.getLogger("app.security")


def utcnow() -> datetime:
    """Current time as an aware UTC datetime."""
    return datetime.now(timezone.utc)


def _active_filter(now: datetime):
    return (
        SecurityBlock.unblocked_at.is_(None),
        or_(SecurityBlock.expires_at.is_(None), SecurityBlock.expires_at > now),
    )


def get_active_block(db: Session, block_type: str, value: str) -> SecurityBlock | None:
    """Return the active block for (type, value) that lasts longest, if any."""
    now = utcnow()
    return (
        db.query(SecurityBlock)
        .filter(
            SecurityBlock.block_type == block_type,
            SecurityBlock.value == value,
            *_active_filter(now),
        )
        .order_by(SecurityBlock.expires_at.desc().nulls_first())
        .first()
    )


def list_active_blocks(db: Session, block_type: str | None = None) -> list[SecurityBlock]:
    """All currently active blocks, newest first."""
    query = db.query(SecurityBlock).filter(*_active_filter(utcnow()))
    if block_type:
        query = query.filter(SecurityBlock.block_type == block_type)
    return query.order_by(SecurityBlock.created_at.desc()).all()


def query_block_history(db: Session, block_type: str | None = None):
    """Query for past (expired or unblocked) blocks, newest first."""
    now = utcnow()
    query = db.query(SecurityBlock).filter(
        or_(
            SecurityBlock.unblocked_at.is_not(None),
            SecurityBlock.expires_at <= now,
        )
    )
    if block_type:
        query = query.filter(SecurityBlock.block_type == block_type)
    return query.order_by(SecurityBlock.created_at.desc())


def last_reset_time(db: Session, block_type: str, value: str) -> datetime | None:
    """
    Latest moment a block on (type, value) was created or lifted.

    Failure counters only count failures after this moment, so a block
    never extends itself and lifting a block gives a clean slate.
    """
    created, unblocked = (
        db.query(
            func.max(SecurityBlock.created_at),
            func.max(SecurityBlock.unblocked_at),
        )
        .filter(
            SecurityBlock.block_type == block_type,
            SecurityBlock.value == value,
        )
        .one()
    )
    times = [t for t in (created, unblocked) if t is not None]
    return max(times) if times else None


def create_block(
    db: Session,
    block_type: str,
    value: str,
    reason: str,
    source: str,
    duration: timedelta | None,
    created_by: int | None = None,
) -> SecurityBlock:
    """Insert a new block. duration=None means it never expires."""
    now = utcnow()
    block = SecurityBlock(
        block_type=block_type,
        value=value,
        reason=reason,
        source=source,
        created_at=now,
        expires_at=(now + duration) if duration else None,
        created_by=created_by,
    )
    db.add(block)
    db.commit()
    db.refresh(block)

    until = block.expires_at.astimezone().strftime("%H:%M") if block.expires_at else "never"
    label = "ACCOUNT LOCKED | user" if block_type == BLOCK_TYPE_ACCOUNT else "IP BLOCKED | ip"
    logger.warning("%s=%s | until=%s | source=%s", label, value, until, source)
    return block


def unblock(db: Session, block: SecurityBlock, by_user_id: int | None = None) -> SecurityBlock:
    """Lift one block (kept in history)."""
    block.unblocked_at = utcnow()
    block.unblocked_by = by_user_id
    db.commit()
    db.refresh(block)
    logger.info(
        "UNBLOCKED | %s=%s | by=%s",
        "user" if block.block_type == BLOCK_TYPE_ACCOUNT else "ip",
        block.value,
        by_user_id if by_user_id is not None else "cli",
    )
    return block


def unblock_matching(
    db: Session,
    block_type: str | None = None,
    value: str | None = None,
    by_user_id: int | None = None,
) -> int:
    """Lift every active block matching the filters. Returns how many."""
    query = db.query(SecurityBlock).filter(*_active_filter(utcnow()))
    if block_type:
        query = query.filter(SecurityBlock.block_type == block_type)
    if value:
        query = query.filter(SecurityBlock.value == value)
    blocks = query.all()
    for block in blocks:
        unblock(db, block, by_user_id)
    return len(blocks)


__all__ = [
    "BLOCK_TYPE_ACCOUNT",
    "BLOCK_TYPE_IP",
    "utcnow",
    "get_active_block",
    "list_active_blocks",
    "query_block_history",
    "last_reset_time",
    "create_block",
    "unblock",
    "unblock_matching",
]
