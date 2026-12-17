"""
FastAPI application: routers, CORS, error handling and API documentation.

The database schema is managed by Alembic; migrations run at startup.
"""

import logging
import sys
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app import models  # noqa: F401  (registers all tables)
from app.db_migrations import run_migrations
from app.schemas.common import HealthResponse, RootResponse
from app.security.login_protection import LoginProtectionError

from app.routes.auth import router as auth_router
from app.routes.alerts import router as alerts_router
from app.routes.incidents import router as incidents_router
from app.routes.analytics import router as analytics_router
from app.routes.security import router as security_router


# Short, consistent console logs
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(message)s",
    datefmt="%H:%M:%S",
)
logging.getLogger("alembic").setLevel(logging.WARNING)


def warn_if_proxy_headers_trusted() -> None:
    """
    Uvicorn trusts X-Forwarded-For from 127.0.0.1 unless started with
    --no-proxy-headers, which would let local callers fake their IP even
    when DEMO_ALLOW_SIMULATED_IP is false.
    """
    running_uvicorn_cli = any("uvicorn" in arg for arg in sys.argv[:1]) or "app.main:app" in sys.argv
    if running_uvicorn_cli and "--no-proxy-headers" not in sys.argv:
        logging.getLogger("app.security").warning(
            "STARTUP | uvicorn was started without --no-proxy-headers: "
            "X-Forwarded-For from 127.0.0.1 is trusted by uvicorn itself. "
            "Add --no-proxy-headers to the start command."
        )


@asynccontextmanager
async def lifespan(app: FastAPI):
    run_migrations()
    warn_if_proxy_headers_trusted()
    yield


API_DESCRIPTION = """
AI-powered cybersecurity threat detection and incident response.

## Authentication
Log in with **POST /auth/login**, then click **Authorize** and paste the
`access_token`. Admin-only actions require `users.role = "admin"`
(make a user admin with `python -m app.scripts.make_admin <username>`).

## Login protection errors
Login protections return one error format:

```json
{"code": "ACCOUNT_LOCKED", "message": "...", "retry_after_seconds": 1200, "captcha_required": false}
```

| Status | code | Meaning |
|---|---|---|
| 400 | `CAPTCHA_REQUIRED` / `CAPTCHA_INVALID` | Solve GET /auth/captcha and resend |
| 401 | `INVALID_CREDENTIALS` | Wrong username or password |
| 403 | `IP_BLOCKED` | The IP is on the blocklist (login and register only) |
| 423 | `ACCOUNT_LOCKED` | Too many failures for this username |
| 429 | `RATE_LIMITED` / `TOO_SOON` | Per-IP request limit or progressive delay |

A `Retry-After` header is sent whenever `retry_after_seconds` is set.
Other endpoints use FastAPI's standard `{"detail": "..."}` error body.
"""

TAGS_METADATA = [
    {"name": "Authentication",
     "description": "Register, log in (with brute-force protections), CAPTCHA and current user."},
    {"name": "Login Protection",
     "description": "Login attempt history, locked accounts, IP blocklist and protection settings. "
                    "Logged-in users can view; changes are admin-only."},
    {"name": "Security Alerts",
     "description": "Alerts raised by the rule-based detectors, the ML model and the login protections."},
    {"name": "Incident Management",
     "description": "Incidents opened from security alerts and their investigation."},
    {"name": "Analytics Dashboard",
     "description": "Aggregated counts for the dashboard and charts."},
    {"name": "System", "description": "Service status."},
]


app = FastAPI(
    title="Cyber Threat Detection Platform",
    description=API_DESCRIPTION,
    version="1.1.0",
    openapi_tags=TAGS_METADATA,
    lifespan=lifespan
)


@app.exception_handler(LoginProtectionError)
async def login_protection_error_handler(request: Request, exc: LoginProtectionError):
    """Send protection errors in the shared format, with Retry-After when relevant."""
    headers = {}
    if exc.retry_after_seconds:
        headers["Retry-After"] = str(exc.retry_after_seconds)
    return JSONResponse(status_code=exc.status_code, content=exc.to_dict(), headers=headers)


# Allow React frontend to communicate with FastAPI
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Retry-After"],
)


# Register API routers
app.include_router(auth_router)
app.include_router(security_router)
app.include_router(alerts_router)
app.include_router(incidents_router)
app.include_router(analytics_router)


@app.get("/", response_model=RootResponse, tags=["System"], summary="API status message")
def root():
    return {
        "message": "Cyber Threat Detection Platform API is running",
        "status": "online"
    }


@app.get("/health", response_model=HealthResponse, tags=["System"], summary="Health check",
         description='Returns `{"status": "healthy"}` when the API is running.')
def health_check():
    return {
        "status": "healthy"
    }
