"""
Login protections against password guessing.

Checked at the START of /auth/login, before the password is looked at,
in this order:

    1. IP blocklist          -> 403 IP_BLOCKED
    2. IP request rate       -> 429 RATE_LIMITED
    3. Account lockout       -> 423 ACCOUNT_LOCKED
    4. Progressive delay     -> 429 TOO_SOON
    5. CAPTCHA               -> 400 CAPTCHA_REQUIRED / CAPTCHA_INVALID

After a wrong password the failure is recorded and may create an account
lock (LOCKOUT_MAX_FAILURES) or an IP block (IP_MAX_FAILURES); otherwise
401 INVALID_CREDENTIALS is returned with hints for the next attempt.

Every attempt is stored in login_events with outcome success / failed /
blocked. Blocked attempts never count as failures, and failure counters
restart whenever a lock or block is created or lifted, so a block can
never extend itself. All limits come from app.config.settings.
"""

import ipaddress
import logging
import math
from datetime import datetime, timedelta

from fastapi import Request
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.config import settings
from app.models.login_event import (
    LoginEvent,
    OUTCOME_SUCCESS,
    OUTCOME_FAILED,
    OUTCOME_BLOCKED,
)
from app.models.security_block import (
    BLOCK_TYPE_ACCOUNT,
    BLOCK_TYPE_IP,
    SOURCE_AUTOMATIC,
)
from app.security import captcha_service
from app.services import block_service
from app.services.alert_service import create_security_alert
from app.services.block_service import utcnow


logger = logging.getLogger("app.security")


# ---------------------------------------------------------------------
# Error format
# ---------------------------------------------------------------------

ACCOUNT_LOCKED = "ACCOUNT_LOCKED"
IP_BLOCKED = "IP_BLOCKED"
RATE_LIMITED = "RATE_LIMITED"
TOO_SOON = "TOO_SOON"
CAPTCHA_REQUIRED = "CAPTCHA_REQUIRED"
CAPTCHA_INVALID = "CAPTCHA_INVALID"
INVALID_CREDENTIALS = "INVALID_CREDENTIALS"


class LoginProtectionError(Exception):
    """
    An error returned as
    {"code", "message", "retry_after_seconds", "captcha_required"}
    with a Retry-After header when retry_after_seconds is set.
    """

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        retry_after_seconds: int | None = None,
        captcha_required: bool = False,
    ):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.retry_after_seconds = retry_after_seconds
        self.captcha_required = captcha_required

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "message": self.message,
            "retry_after_seconds": self.retry_after_seconds,
            "captcha_required": self.captcha_required,
        }


def _seconds_until(moment: datetime | None) -> int | None:
    if moment is None:
        return None
    return max(1, math.ceil((moment - utcnow()).total_seconds()))


def _ip_blocked_error(block, captcha_needed: bool = False) -> LoginProtectionError:
    if block.expires_at is None:
        message = "Login from this IP address has been blocked by an administrator."
    else:
        message = "Login from this IP address is temporarily blocked."
    return LoginProtectionError(
        403, IP_BLOCKED, message, _seconds_until(block.expires_at), captcha_needed
    )


def _account_locked_error(block) -> LoginProtectionError:
    return LoginProtectionError(
        423,
        ACCOUNT_LOCKED,
        "Too many failed login attempts. This account is temporarily locked.",
        _seconds_until(block.expires_at),
    )


# ---------------------------------------------------------------------
# Client IP
# ---------------------------------------------------------------------

def get_client_ip(request: Request) -> str:
    """
    The caller's IP. X-Forwarded-For is trusted ONLY when
    DEMO_ALLOW_SIMULATED_IP is true (demo script); otherwise ignored.
    """
    if settings.DEMO_ALLOW_SIMULATED_IP:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            candidate = forwarded.split(",")[0].strip()
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                pass
    return request.client.host if request.client else "127.0.0.1"


def is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


# ---------------------------------------------------------------------
# Counters
# ---------------------------------------------------------------------

def _latest(*times: datetime | None) -> datetime | None:
    present = [t for t in times if t is not None]
    return max(present) if present else None


def _last_success(db: Session, username: str) -> datetime | None:
    return (
        db.query(func.max(LoginEvent.timestamp))
        .filter(
            LoginEvent.attempted_username == username,
            LoginEvent.outcome == OUTCOME_SUCCESS,
        )
        .scalar()
    )


def username_failures(db: Session, username: str) -> int:
    """Failures for a username since its last success / lock change, within the lockout window."""
    window_start = utcnow() - timedelta(minutes=settings.LOCKOUT_WINDOW_MINUTES)
    since = _latest(
        window_start,
        _last_success(db, username),
        block_service.last_reset_time(db, BLOCK_TYPE_ACCOUNT, username),
    )
    return (
        db.query(LoginEvent)
        .filter(
            LoginEvent.attempted_username == username,
            LoginEvent.outcome == OUTCOME_FAILED,
            LoginEvent.timestamp > since,
        )
        .count()
    )


def ip_failures(db: Session, ip: str) -> int:
    """Failures from an IP (any username) since its last block change, within the IP window."""
    window_start = utcnow() - timedelta(minutes=settings.IP_FAILURE_WINDOW_MINUTES)
    since = _latest(window_start, block_service.last_reset_time(db, BLOCK_TYPE_IP, ip))
    return (
        db.query(LoginEvent)
        .filter(
            LoginEvent.source_ip == ip,
            LoginEvent.outcome == OUTCOME_FAILED,
            LoginEvent.timestamp > since,
        )
        .count()
    )


def pair_failures(db: Session, username: str, ip: str) -> tuple[int, datetime | None]:
    """Consecutive failures for (username, IP) and the time of the latest one."""
    window_start = utcnow() - timedelta(minutes=settings.LOCKOUT_WINDOW_MINUTES)
    since = _latest(
        window_start,
        _last_success(db, username),
        block_service.last_reset_time(db, BLOCK_TYPE_ACCOUNT, username),
        block_service.last_reset_time(db, BLOCK_TYPE_IP, ip),
    )
    count, last = (
        db.query(func.count(LoginEvent.id), func.max(LoginEvent.timestamp))
        .filter(
            LoginEvent.attempted_username == username,
            LoginEvent.source_ip == ip,
            LoginEvent.outcome == OUTCOME_FAILED,
            LoginEvent.timestamp > since,
        )
        .one()
    )
    return count, last


def backoff_seconds(consecutive_failures: int) -> int:
    """Wait required after N consecutive failures: 0, ..., 1, 2, 4, 8 ... capped."""
    if consecutive_failures < settings.BACKOFF_START_AFTER_FAILURES:
        return 0
    exponent = consecutive_failures - settings.BACKOFF_START_AFTER_FAILURES
    return min(
        settings.BACKOFF_BASE_SECONDS * (2 ** min(exponent, 30)),
        settings.BACKOFF_MAX_SECONDS,
    )


def next_attempt_wait(db: Session, username: str, ip: str) -> int | None:
    """Seconds until (username, IP) may try again, or None if it may try now."""
    count, last = pair_failures(db, username, ip)
    delay = backoff_seconds(count)
    if delay == 0 or last is None:
        return None
    allowed_at = last + timedelta(seconds=delay)
    if allowed_at <= utcnow():
        return None
    return _seconds_until(allowed_at)


def is_captcha_required(db: Session, username: str, ip: str) -> bool:
    threshold = settings.CAPTCHA_AFTER_FAILURES
    return username_failures(db, username) >= threshold or ip_failures(db, ip) >= threshold


def _rate_limit_wait(db: Session, ip: str) -> int | None:
    """Seconds until the IP is under the per-minute limit, or None if under it now."""
    window_start = utcnow() - timedelta(seconds=60)
    count, oldest = (
        db.query(func.count(LoginEvent.id), func.min(LoginEvent.timestamp))
        .filter(
            LoginEvent.source_ip == ip,
            LoginEvent.timestamp > window_start,
            # requests rejected by the rate limiter itself are not counted
            ~(
                (LoginEvent.outcome == OUTCOME_BLOCKED)
                & (LoginEvent.block_reason == RATE_LIMITED)
            ),
        )
        .one()
    )
    if count < settings.IP_MAX_REQUESTS_PER_MINUTE or oldest is None:
        return None
    return _seconds_until(oldest + timedelta(seconds=60))


# ---------------------------------------------------------------------
# Recording
# ---------------------------------------------------------------------

def record_attempt(
    db: Session,
    username: str,
    ip: str,
    user_agent: str | None,
    outcome: str,
    reason: str | None = None,
    user_id: int | None = None,
) -> LoginEvent:
    """Store one login attempt in login_events."""
    event = LoginEvent(
        user_id=user_id,
        attempted_username=username,
        source_ip=ip,
        success=(outcome == OUTCOME_SUCCESS),
        outcome=outcome,
        block_reason=reason,
        user_agent=(user_agent or "")[:255] or None,
        timestamp=utcnow(),
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


def _reject(db, username, ip, user_agent, error: LoginProtectionError):
    record_attempt(db, username, ip, user_agent, OUTCOME_BLOCKED, reason=error.code)
    logger.info(
        "LOGIN BLOCKED | user=%s | ip=%s | reason=%s | retry_after=%s",
        username, ip, error.code, error.retry_after_seconds,
    )
    raise error


# ---------------------------------------------------------------------
# Checks before the password
# ---------------------------------------------------------------------

def ensure_ip_not_blocked(db: Session, ip: str) -> None:
    """Raise IP_BLOCKED if the IP is on the blocklist (used by /auth/register)."""
    block = block_service.get_active_block(db, BLOCK_TYPE_IP, ip)
    if block:
        raise _ip_blocked_error(block)


def enforce_pre_login_checks(
    db: Session,
    username: str,
    ip: str,
    user_agent: str | None,
    captcha_id: str | None,
    captcha_answer: str | None,
) -> None:
    """
    Run all protections before the password is checked. On rejection the
    attempt is recorded as "blocked" and a LoginProtectionError is raised.
    """
    # 1. IP blocklist
    ip_block = block_service.get_active_block(db, BLOCK_TYPE_IP, ip)
    if ip_block:
        _reject(db, username, ip, user_agent, _ip_blocked_error(ip_block))

    # 2. General request rate per IP
    wait = _rate_limit_wait(db, ip)
    if wait:
        _reject(db, username, ip, user_agent, LoginProtectionError(
            429, RATE_LIMITED,
            f"Too many login requests from this IP. "
            f"Limit is {settings.IP_MAX_REQUESTS_PER_MINUTE} per minute.",
            wait,
        ))

    # 3. Account lockout (password is not checked at all)
    lock = block_service.get_active_block(db, BLOCK_TYPE_ACCOUNT, username)
    if lock:
        _reject(db, username, ip, user_agent, _account_locked_error(lock))

    captcha_needed = is_captcha_required(db, username, ip)

    # 4. Progressive delay for (username, IP)
    wait = next_attempt_wait(db, username, ip)
    if wait:
        _reject(db, username, ip, user_agent, LoginProtectionError(
            429, TOO_SOON,
            f"Please wait {wait} seconds before trying again.",
            wait,
            captcha_needed,
        ))

    # 5. CAPTCHA
    if captcha_needed:
        if not captcha_id or not captcha_answer:
            _reject(db, username, ip, user_agent, LoginProtectionError(
                400, CAPTCHA_REQUIRED,
                "Please complete the CAPTCHA to continue.",
                captcha_required=True,
            ))
        if not captcha_service.verify_and_consume(db, captcha_id, captcha_answer, ip):
            _reject(db, username, ip, user_agent, LoginProtectionError(
                400, CAPTCHA_INVALID,
                "The CAPTCHA answer was wrong or has expired. Please try a new one.",
                captcha_required=True,
            ))


# ---------------------------------------------------------------------
# After the password check
# ---------------------------------------------------------------------

def _lock_account(db: Session, username: str, ip: str, event_id: int):
    minutes = settings.LOCKOUT_DURATION_MINUTES
    block = block_service.create_block(
        db, BLOCK_TYPE_ACCOUNT, username,
        reason=f"{settings.LOCKOUT_MAX_FAILURES} failed login attempts "
               f"(last from IP {ip})",
        source=SOURCE_AUTOMATIC,
        duration=timedelta(minutes=minutes),
    )
    create_security_alert(
        db=db,
        alert_type="Account Locked",
        description=(
            f"Username '{username}' was locked for {minutes} minutes after "
            f"{settings.LOCKOUT_MAX_FAILURES} failed login attempts "
            f"(last attempt from IP {ip})."
        ),
        risk_score=settings.ACCOUNT_LOCKED_RISK_SCORE,
        severity=settings.ACCOUNT_LOCKED_SEVERITY,
        source_ip=ip,
        login_event_id=event_id,
    )
    return block


def block_ip_automatically(
    db: Session,
    ip: str,
    reason: str,
    duration: timedelta,
    event_id: int | None = None,
):
    """Create an automatic IP block plus an "IP Blocked" alert (if not already blocked)."""
    if block_service.get_active_block(db, BLOCK_TYPE_IP, ip):
        return None
    block = block_service.create_block(
        db, BLOCK_TYPE_IP, ip, reason=reason,
        source=SOURCE_AUTOMATIC, duration=duration,
    )
    create_security_alert(
        db=db,
        alert_type="IP Blocked",
        description=f"IP {ip} was blocked automatically: {reason}.",
        risk_score=settings.IP_BLOCKED_RISK_SCORE,
        severity=settings.IP_BLOCKED_SEVERITY,
        source_ip=ip,
        login_event_id=event_id,
    )
    return block


def apply_detector_auto_block(db: Session, ip: str, trigger: str, event_id: int | None):
    """
    24-hour blocklist entry when Password Spraying or High Login Velocity
    is detected (whether or not a new alert was created). Loopback
    addresses are exempt when AUTO_BLOCK_EXEMPT_LOOPBACK is true.
    """
    if settings.AUTO_BLOCK_EXEMPT_LOOPBACK and is_loopback(ip):
        logger.info("AUTO BLOCK SKIPPED | ip=%s | trigger=%s | reason=loopback exempt", ip, trigger)
        return None
    hours = settings.AUTO_BLOCK_DURATION_HOURS
    return block_ip_automatically(
        db, ip,
        reason=f"{trigger} detected (blocked for {hours} h)",
        duration=timedelta(hours=hours),
        event_id=event_id,
    )


def handle_failed_login(
    db: Session,
    username: str,
    ip: str,
    user_agent: str | None,
) -> tuple[LoginEvent, LoginProtectionError | None]:
    """
    Record a wrong-password attempt and apply the IP-block and lockout
    thresholds. Returns (event, ACCOUNT_LOCKED error or None). The caller
    runs the detectors, then sends the lock error or
    build_invalid_credentials_error().
    """
    event = record_attempt(db, username, ip, user_agent, OUTCOME_FAILED)

    user_fails = username_failures(db, username)
    ip_fails = ip_failures(db, ip)

    logger.info(
        "LOGIN FAILED | user=%s | ip=%s | failures=%d/%d | ip_failures=%d/%d",
        username, ip,
        user_fails, settings.LOCKOUT_MAX_FAILURES,
        ip_fails, settings.IP_MAX_FAILURES,
    )

    if ip_fails >= settings.IP_MAX_FAILURES:
        block_ip_automatically(
            db, ip,
            reason=f"{settings.IP_MAX_FAILURES} failed logins within "
                   f"{settings.IP_FAILURE_WINDOW_MINUTES} minutes",
            duration=timedelta(minutes=settings.IP_BLOCK_DURATION_MINUTES),
            event_id=event.id,
        )

    if user_fails >= settings.LOCKOUT_MAX_FAILURES:
        lock = block_service.get_active_block(db, BLOCK_TYPE_ACCOUNT, username)
        lock = lock or _lock_account(db, username, ip, event.id)
        return event, _account_locked_error(lock)

    return event, None


def build_invalid_credentials_error(db: Session, username: str, ip: str) -> LoginProtectionError:
    """
    The response for a wrong password: 403 if the IP is now blocked,
    otherwise 401 with hints (CAPTCHA needed next time, wait before retry).
    """
    ip_block = block_service.get_active_block(db, BLOCK_TYPE_IP, ip)
    captcha_needed = is_captcha_required(db, username, ip)
    if ip_block:
        return _ip_blocked_error(ip_block, captcha_needed)
    return LoginProtectionError(
        401,
        INVALID_CREDENTIALS,
        "Invalid username or password.",
        next_attempt_wait(db, username, ip),
        captcha_needed,
    )


def record_successful_login(
    db: Session, username: str, user_id: int, ip: str, user_agent: str | None
) -> LoginEvent:
    """Store a successful login (this resets the username's failure count)."""
    event = record_attempt(
        db, username, ip, user_agent, OUTCOME_SUCCESS, user_id=user_id
    )
    logger.info("LOGIN SUCCESS | user=%s | ip=%s", username, ip)
    return event


def current_settings() -> dict:
    """The protection limits in force (shown read-only in the UI)."""
    s = settings
    return {
        "lockout_max_failures": s.LOCKOUT_MAX_FAILURES,
        "lockout_window_minutes": s.LOCKOUT_WINDOW_MINUTES,
        "lockout_duration_minutes": s.LOCKOUT_DURATION_MINUTES,
        "ip_max_failures": s.IP_MAX_FAILURES,
        "ip_failure_window_minutes": s.IP_FAILURE_WINDOW_MINUTES,
        "ip_block_duration_minutes": s.IP_BLOCK_DURATION_MINUTES,
        "ip_max_requests_per_minute": s.IP_MAX_REQUESTS_PER_MINUTE,
        "backoff_start_after_failures": s.BACKOFF_START_AFTER_FAILURES,
        "backoff_base_seconds": s.BACKOFF_BASE_SECONDS,
        "backoff_max_seconds": s.BACKOFF_MAX_SECONDS,
        "captcha_after_failures": s.CAPTCHA_AFTER_FAILURES,
        "captcha_ttl_seconds": s.CAPTCHA_TTL_SECONDS,
        "auto_block_duration_hours": s.AUTO_BLOCK_DURATION_HOURS,
        "auto_block_exempt_loopback": s.AUTO_BLOCK_EXEMPT_LOOPBACK,
        "demo_allow_simulated_ip": s.DEMO_ALLOW_SIMULATED_IP,
        "spraying_username_threshold": s.SPRAYING_USERNAME_THRESHOLD,
        "spraying_window_minutes": s.SPRAYING_WINDOW_MINUTES,
        "velocity_threshold": s.VELOCITY_THRESHOLD,
        "velocity_window_seconds": s.VELOCITY_WINDOW_SECONDS,
    }
