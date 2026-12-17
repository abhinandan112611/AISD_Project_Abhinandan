"""
Login-protection endpoints: login attempt history and summary, locked
accounts / blocked IPs, the manual IP blocklist and the current limits.

Any logged-in user can view; adding and removing blocks is admin-only.
"""

from datetime import datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.login_event import (
    LoginEvent,
    OUTCOME_SUCCESS,
    OUTCOME_FAILED,
    OUTCOME_BLOCKED,
)
from app.models.user import User
from app.models.security_block import SecurityBlock, BLOCK_TYPE_IP, SOURCE_MANUAL
from app.schemas.common import DetailResponse
from app.schemas.protection import (
    BlockPage,
    BlockResponse,
    BlocklistCreate,
    CountByValue,
    LoginAttemptPage,
    LoginAttemptSummary,
    OutcomeTotals,
    ProtectionSettingsResponse,
)
from app.security.dependencies import get_current_user, require_admin
from app.security.login_protection import current_settings
from app.services import block_service
from app.services.block_service import utcnow


router = APIRouter(prefix="/security", tags=["Login Protection"])

ADMIN_ERRORS = {
    401: {"model": DetailResponse, "description": "Not logged in."},
    403: {"model": DetailResponse, "description": "Administrator role required."},
}


def _username(db: Session, user_id: int | None) -> str | None:
    if user_id is None:
        return None
    user = db.get(User, user_id)
    return user.username if user else None


def _to_block_response(block: SecurityBlock, db: Session) -> BlockResponse:
    data = BlockResponse.model_validate(block)
    data.unblocked_by_username = _username(db, block.unblocked_by)
    data.created_by_username = _username(db, block.created_by)
    now = utcnow()
    active = block.unblocked_at is None and (block.expires_at is None or block.expires_at > now)
    if active and block.expires_at is not None:
        data.seconds_remaining = max(0, int((block.expires_at - now).total_seconds()))
    return data


# ---------------------------------------------------------------------
# Login attempts
# ---------------------------------------------------------------------

@router.get(
    "/login-attempts",
    response_model=LoginAttemptPage,
    summary="List login attempts",
    description=(
        "All login attempts, newest first, with pagination. Filter by outcome, "
        "username, IP, a free-text `search` (matches username or IP) and a date range."
    ),
)
def list_login_attempts(
    outcome: Literal["success", "failed", "blocked"] | None = None,
    username: str | None = Query(default=None, description="Exact username"),
    ip: str | None = Query(default=None, description="Exact IP address"),
    search: str | None = Query(default=None, description="Part of a username or IP"),
    date_from: datetime | None = Query(default=None, description="ISO date/time, inclusive"),
    date_to: datetime | None = Query(default=None, description="ISO date/time, inclusive"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    query = db.query(LoginEvent)
    if outcome:
        query = query.filter(LoginEvent.outcome == outcome)
    if username:
        query = query.filter(LoginEvent.attempted_username == username)
    if ip:
        query = query.filter(LoginEvent.source_ip == ip)
    if search:
        pattern = f"%{search.strip()}%"
        query = query.filter(or_(
            LoginEvent.attempted_username.ilike(pattern),
            LoginEvent.source_ip.ilike(pattern),
        ))
    if date_from:
        query = query.filter(LoginEvent.timestamp >= date_from)
    if date_to:
        query = query.filter(LoginEvent.timestamp <= date_to)

    total = query.count()
    items = (
        query.order_by(LoginEvent.timestamp.desc(), LoginEvent.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return LoginAttemptPage(items=items, total=total, page=page, page_size=page_size)


def _totals(db: Session, since: datetime) -> OutcomeTotals:
    rows = dict(
        db.query(LoginEvent.outcome, func.count(LoginEvent.id))
        .filter(LoginEvent.timestamp >= since)
        .group_by(LoginEvent.outcome)
        .all()
    )
    success = rows.get(OUTCOME_SUCCESS, 0)
    failed = rows.get(OUTCOME_FAILED, 0)
    blocked = rows.get(OUTCOME_BLOCKED, 0)
    return OutcomeTotals(total=success + failed + blocked, success=success, failed=failed, blocked=blocked)


def _top_failed(db: Session, column, since: datetime) -> list[CountByValue]:
    rows = (
        db.query(column, func.count(LoginEvent.id).label("n"))
        .filter(LoginEvent.outcome == OUTCOME_FAILED, LoginEvent.timestamp >= since)
        .group_by(column)
        .order_by(func.count(LoginEvent.id).desc(), column)
        .limit(5)
        .all()
    )
    return [CountByValue(value=value, failed_attempts=n) for value, n in rows]


@router.get(
    "/login-attempts/summary",
    response_model=LoginAttemptSummary,
    summary="Login attempt summary",
    description=(
        "Totals by outcome for today (server local time) and the last 7 days, "
        "plus the top 5 IPs and usernames by failed attempts in the last 7 days."
    ),
)
def login_attempt_summary(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    local_now = datetime.now().astimezone()
    today_start = local_now.replace(hour=0, minute=0, second=0, microsecond=0)
    week_start = local_now - timedelta(days=7)
    return LoginAttemptSummary(
        today=_totals(db, today_start),
        last_7_days=_totals(db, week_start),
        top_failed_ips=_top_failed(db, LoginEvent.source_ip, week_start),
        top_failed_usernames=_top_failed(db, LoginEvent.attempted_username, week_start),
    )


# ---------------------------------------------------------------------
# Blocks
# ---------------------------------------------------------------------

@router.get(
    "/blocks/active",
    response_model=list[BlockResponse],
    summary="Active locks and blocks",
    description="Locked accounts and blocked IPs that are currently in force, with seconds remaining.",
)
def active_blocks(
    block_type: Literal["account", "ip"] | None = None,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    return [_to_block_response(b, db) for b in block_service.list_active_blocks(db, block_type)]


@router.get(
    "/blocks/history",
    response_model=BlockPage,
    summary="Block history",
    description="Past locks and blocks (expired or lifted), newest first.",
)
def block_history(
    block_type: Literal["account", "ip"] | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    query = block_service.query_block_history(db, block_type)
    total = query.count()
    blocks = query.offset((page - 1) * page_size).limit(page_size).all()
    return BlockPage(
        items=[_to_block_response(b, db) for b in blocks],
        total=total, page=page, page_size=page_size,
    )


@router.post(
    "/blocklist",
    response_model=BlockResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add an IP to the blocklist (admin)",
    description=(
        "Blocks an IP from /auth/login and /auth/register. Other endpoints are "
        "not affected. Leave `expires_in_minutes` empty for a permanent block. "
        "Manual blocks work on any IP, including 127.0.0.1."
    ),
    responses={**ADMIN_ERRORS, 409: {"model": DetailResponse, "description": "IP already blocked."}},
)
def add_ip_to_blocklist(
    data: BlocklistCreate,
    db: Session = Depends(get_db),
    admin=Depends(require_admin),
):
    if block_service.get_active_block(db, BLOCK_TYPE_IP, data.ip):
        raise HTTPException(status_code=409, detail=f"IP {data.ip} is already blocked")
    block = block_service.create_block(
        db, BLOCK_TYPE_IP, data.ip,
        reason=data.reason,
        source=SOURCE_MANUAL,
        duration=timedelta(minutes=data.expires_in_minutes) if data.expires_in_minutes else None,
        created_by=admin.id,
    )
    return _to_block_response(block, db)


def _unblock(block_id: int, db: Session, admin) -> BlockResponse:
    block = db.get(SecurityBlock, block_id)
    if block is None:
        raise HTTPException(status_code=404, detail="Block not found")
    now = utcnow()
    if block.unblocked_at is not None or (block.expires_at is not None and block.expires_at <= now):
        raise HTTPException(status_code=409, detail="Block is no longer active")
    return _to_block_response(block_service.unblock(db, block, admin.id), db)


UNBLOCK_RESPONSES = {
    **ADMIN_ERRORS,
    404: {"model": DetailResponse, "description": "Block not found."},
    409: {"model": DetailResponse, "description": "Block already expired or lifted."},
}


@router.post(
    "/blocks/{block_id}/unblock",
    response_model=BlockResponse,
    summary="Unblock an account or IP (admin)",
    description="Lifts an active lock or block. It stays in the history with who lifted it.",
    responses=UNBLOCK_RESPONSES,
)
def unblock_post(block_id: int, db: Session = Depends(get_db), admin=Depends(require_admin)):
    return _unblock(block_id, db, admin)


@router.delete(
    "/blocks/{block_id}",
    response_model=BlockResponse,
    summary="Unblock an account or IP (admin, DELETE form)",
    description="Same as POST /security/blocks/{block_id}/unblock.",
    responses=UNBLOCK_RESPONSES,
)
def unblock_delete(block_id: int, db: Session = Depends(get_db), admin=Depends(require_admin)):
    return _unblock(block_id, db, admin)


@router.get(
    "/settings",
    response_model=ProtectionSettingsResponse,
    summary="Current protection settings",
    description="The login-protection limits in force (read-only; change them in backend/.env).",
)
def protection_settings(current_user=Depends(get_current_user)):
    return current_settings()
