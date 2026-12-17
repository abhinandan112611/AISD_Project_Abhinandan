"""Authentication endpoints: register, CAPTCHA, login (with protections) and current user."""

import logging

from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.common import DetailResponse, ErrorResponse
from app.schemas.protection import CaptchaResponse
from app.schemas.user import UserCreate, UserLogin, UserResponse, TokenResponse
from app.security import captcha_service
from app.security import login_protection as protection
from app.security.dependencies import get_current_user
from app.security.jwt import create_access_token
from app.services.auth_service import register_user, authenticate_user
from app.services.detection_service import (
    run_failed_login_detectors,
    run_successful_login_detectors,
)


router = APIRouter(prefix="/auth", tags=["Authentication"])

logger = logging.getLogger(__name__)


def _error(description: str) -> dict:
    return {"model": ErrorResponse, "description": description}


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a user account",
    description=(
        "Creates an account with the **analyst** role. "
        "Rejected with 403 `IP_BLOCKED` when the caller's IP is on the blocklist."
    ),
    responses={
        400: {"model": DetailResponse, "description": "Username or email already in use."},
        403: _error("IP_BLOCKED: the caller's IP is on the blocklist."),
    },
)
def register(
    request: Request,
    user_data: UserCreate,
    db: Session = Depends(get_db)
):
    protection.ensure_ip_not_blocked(db, protection.get_client_ip(request))

    try:
        return register_user(
            db=db,
            username=user_data.username,
            email=user_data.email,
            password=user_data.password
        )
    except ValueError as error:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(error)
        )


@router.get(
    "/captcha",
    response_model=CaptchaResponse,
    summary="Get a CAPTCHA challenge",
    description=(
        "Returns a new image CAPTCHA generated on the server. Show `image` to "
        "the user and send `captcha_id` + the typed text with the next "
        "POST /auth/login. Answers are case-insensitive, single-use and "
        "expire after CAPTCHA_TTL_SECONDS (default 5 minutes)."
    ),
)
def get_captcha(request: Request, db: Session = Depends(get_db)):
    challenge_id, image, ttl = captcha_service.create_challenge(
        db, protection.get_client_ip(request)
    )
    return CaptchaResponse(captcha_id=challenge_id, image=image, expires_in_seconds=ttl)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Log in and receive a JWT",
    description=(
        "Checks, in order and **before the password**: IP blocklist, "
        "per-IP request rate, account lockout, progressive delay and CAPTCHA. "
        "Every attempt is stored in login_events as success / failed / blocked.\n\n"
        "All errors use the body `{code, message, retry_after_seconds, captcha_required}` "
        "and a `Retry-After` header when a wait applies. When `captcha_required` is true, "
        "fetch GET /auth/captcha and resend with `captcha_id` and `captcha_answer`."
    ),
    responses={
        400: _error("CAPTCHA_REQUIRED or CAPTCHA_INVALID."),
        401: _error("INVALID_CREDENTIALS: wrong username or password."),
        403: _error("IP_BLOCKED: the IP is on the blocklist."),
        423: _error("ACCOUNT_LOCKED: too many failures for this username."),
        429: _error("RATE_LIMITED (too many requests per minute) or TOO_SOON (progressive delay)."),
    },
)
def login(
    request: Request,
    user_data: UserLogin,
    db: Session = Depends(get_db)
):
    username = user_data.username
    source_ip = protection.get_client_ip(request)
    user_agent = request.headers.get("user-agent")

    # 1-5: protections, before the password is checked
    protection.enforce_pre_login_checks(
        db, username, source_ip, user_agent,
        user_data.captcha_id, user_data.captcha_answer,
    )

    user = authenticate_user(db=db, username=username, password=user_data.password)

    if not user:
        event, lock_error = protection.handle_failed_login(
            db, username, source_ip, user_agent
        )
        run_failed_login_detectors(db, username, source_ip, event.id)
        raise lock_error or protection.build_invalid_credentials_error(
            db, username, source_ip
        )

    event = protection.record_successful_login(
        db, user.username, user.id, source_ip, user_agent
    )
    run_successful_login_detectors(db, user.username, source_ip, event.id)

    return TokenResponse(access_token=create_access_token(user.id))


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Current user",
    description="Returns the logged-in user (username, email and role).",
)
def get_me(
    current_user=Depends(get_current_user)
):
    return current_user
