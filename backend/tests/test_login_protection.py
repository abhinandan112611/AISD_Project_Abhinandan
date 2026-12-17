"""
Tests for the five login protections (lockout, IP rate limiting,
progressive delay, CAPTCHA, IP blocklist) and the admin-only actions.

These tests run against the real database but only touch their own
records: usernames starting with "lp_test_" (listed in TEST_USERS) and
IPs from the documentation ranges listed in TEST_IPS. Time is simulated
by moving those records' timestamps back, never by sleeping.
"""

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import or_

from app.config import settings
from app.database import SessionLocal
from app.main import app
from app.models.captcha_challenge import CaptchaChallenge
from app.models.login_event import LoginEvent
from app.models.security_alert import SecurityAlert
from app.models.security_block import SecurityBlock
from app.models.user import User
from app.routes import auth as auth_routes
from app.scripts import make_admin, unblock as unblock_script
from app.security import captcha_service
from app.security import login_protection as lp
from app.security.jwt import create_access_token
from app.security.password import hash_password
from app.services import block_service
from app.services.block_service import utcnow


PASSWORD = "Correct-Horse-9"
CAPTCHA_TEXT = "K7MPQ"

TEST_USERS = [f"lp_test_{name}" for name in (
    "lock", "ghost", "expire", "reset", "rate", "delay", "captcha",
    "blocklist", "notcount", "admin", "analyst", "spray_a", "spray_b",
    "spray_c", "spray_d", "xff", "ipblock_1", "ipblock_2", "ipblock_3",
    "ipblock_4", "ipblock_5",
)]

IP_LOCK = "192.0.2.150"
IP_GHOST = "192.0.2.151"
IP_EXPIRE = "192.0.2.152"
IP_RESET = "192.0.2.153"
IP_RATE = "198.51.100.150"
IP_DELAY = "198.51.100.151"
IP_CAPTCHA = "198.51.100.152"
IP_BLOCKLIST = "203.0.113.150"
IP_NOTCOUNT = "203.0.113.151"
IP_SPRAY = "203.0.113.152"
IP_IPBLOCK = "203.0.113.153"
IP_ADMIN = "203.0.113.154"
TEST_IPS = [
    IP_LOCK, IP_GHOST, IP_EXPIRE, IP_RESET, IP_RATE, IP_DELAY, IP_CAPTCHA,
    IP_BLOCKLIST, IP_NOTCOUNT, IP_SPRAY, IP_IPBLOCK, IP_ADMIN,
]


def user(name: str) -> str:
    username = f"lp_test_{name}"
    assert username in TEST_USERS
    return username


# ---------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------

def cleanup(db):
    """Delete only records created by these tests."""
    event_ids = [
        e.id for e in db.query(LoginEvent.id).filter(or_(
            LoginEvent.source_ip.in_(TEST_IPS),
            LoginEvent.attempted_username.in_(TEST_USERS),
        ))
    ]
    alert_filter = SecurityAlert.source_ip.in_(TEST_IPS)
    if event_ids:
        alert_filter = or_(alert_filter, SecurityAlert.login_event_id.in_(event_ids))
    db.query(SecurityAlert).filter(alert_filter).delete(synchronize_session=False)
    if event_ids:
        db.query(LoginEvent).filter(LoginEvent.id.in_(event_ids)).delete(synchronize_session=False)
    db.query(SecurityBlock).filter(
        SecurityBlock.value.in_(TEST_IPS + TEST_USERS)
    ).delete(synchronize_session=False)
    db.query(CaptchaChallenge).filter(
        CaptchaChallenge.client_ip.in_(TEST_IPS)
    ).delete(synchronize_session=False)
    db.query(User).filter(User.username.in_(TEST_USERS)).delete(synchronize_session=False)
    db.commit()


@pytest.fixture
def db():
    session = SessionLocal()
    cleanup(session)
    try:
        yield session
    finally:
        session.rollback()
        cleanup(session)
        session.close()


@pytest.fixture
def client(monkeypatch):
    # Allow X-Forwarded-For so each test can use its own documentation IP
    monkeypatch.setattr(settings, "DEMO_ALLOW_SIMULATED_IP", True)
    # Known CAPTCHA text so tests can solve it
    monkeypatch.setattr(captcha_service, "generate_captcha_text", lambda: CAPTCHA_TEXT)
    return TestClient(app)


def create_user(db, username, role="analyst"):
    u = User(
        username=username,
        email=f"{username}@test.invalid",
        password_hash=hash_password(PASSWORD),
        role=role,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


def post_login(client, username, password, ip, **extra):
    return client.post(
        "/auth/login",
        json={"username": username, "password": password, **extra},
        headers={"X-Forwarded-For": ip},
    )


def get_captcha(client, ip):
    return client.get("/auth/captcha", headers={"X-Forwarded-For": ip}).json()["captcha_id"]


def travel(db, seconds, usernames=(), ips=()):
    """Simulate time passing: move these test records `seconds` into the past."""
    delta = timedelta(seconds=seconds)
    conditions = []
    if ips:
        conditions.append(LoginEvent.source_ip.in_(ips))
    if usernames:
        conditions.append(LoginEvent.attempted_username.in_(usernames))
    for event in db.query(LoginEvent).filter(or_(*conditions)):
        event.timestamp = event.timestamp - delta
    for block in db.query(SecurityBlock).filter(SecurityBlock.value.in_(list(usernames) + list(ips))):
        block.created_at = block.created_at - delta
        if block.expires_at:
            block.expires_at = block.expires_at - delta
        if block.unblocked_at:
            block.unblocked_at = block.unblocked_at - delta
    for challenge in db.query(CaptchaChallenge).filter(CaptchaChallenge.client_ip.in_(ips)):
        challenge.created_at = challenge.created_at - delta
        challenge.expires_at = challenge.expires_at - delta
    db.commit()


def attempt(client, db, username, password, ip):
    """
    One login attempt as a patient human would make it: wait out any
    progressive delay and solve the CAPTCHA when asked.
    """
    extra = {}
    for _ in range(4):
        r = post_login(client, username, password, ip, **extra)
        code = r.json().get("code")
        if code == "TOO_SOON":
            travel(db, r.json()["retry_after_seconds"] + 1, [username], [ip])
            continue
        if code in ("CAPTCHA_REQUIRED", "CAPTCHA_INVALID"):
            extra = {"captcha_id": get_captcha(client, ip), "captcha_answer": CAPTCHA_TEXT}
            continue
        return r
    return r


def outcomes(db, username):
    return [
        (e.outcome, e.block_reason)
        for e in db.query(LoginEvent)
        .filter(LoginEvent.attempted_username == username)
        .order_by(LoginEvent.id)
    ]


# ---------------------------------------------------------------------
# 1. Account lockout
# ---------------------------------------------------------------------

def test_lockout_after_five_failures_and_correct_password_rejected(client, db, monkeypatch):
    name = user("lock")
    create_user(db, name)

    codes = [attempt(client, db, name, "wrong-password", IP_LOCK) for _ in range(5)]
    assert [r.status_code for r in codes] == [401, 401, 401, 401, 423]
    locked = codes[-1]
    assert locked.json()["code"] == "ACCOUNT_LOCKED"
    assert 1700 <= locked.json()["retry_after_seconds"] <= 1800
    assert locked.headers["Retry-After"] == str(locked.json()["retry_after_seconds"])

    # While locked the password must not even be checked
    def must_not_be_called(**kwargs):
        raise AssertionError("password was checked while the account was locked")

    monkeypatch.setattr(auth_routes, "authenticate_user", must_not_be_called)
    r = post_login(client, name, PASSWORD, IP_LOCK)
    assert r.status_code == 423
    assert r.json()["code"] == "ACCOUNT_LOCKED"
    assert outcomes(db, name)[-1] == ("blocked", "ACCOUNT_LOCKED")

    block = block_service.get_active_block(db, "account", name)
    assert block is not None and block.source == "automatic"
    assert db.query(SecurityAlert).filter(
        SecurityAlert.alert_type == "Account Locked", SecurityAlert.source_ip == IP_LOCK
    ).count() == 1


def test_unknown_username_is_locked_the_same_way(client, db):
    name = user("ghost")  # no such user
    responses = [attempt(client, db, name, "whatever", IP_GHOST) for _ in range(5)]
    assert responses[0].json() == {
        "code": "INVALID_CREDENTIALS",
        "message": "Invalid username or password.",
        "retry_after_seconds": None,
        "captcha_required": False,
    }
    assert responses[-1].status_code == 423
    assert post_login(client, name, "whatever", IP_GHOST).status_code == 423


def test_lock_expires_after_lock_duration(client, db):
    name = user("expire")
    create_user(db, name)
    for _ in range(5):
        attempt(client, db, name, "wrong-password", IP_EXPIRE)
    assert post_login(client, name, PASSWORD, IP_EXPIRE).status_code == 423

    travel(db, settings.LOCKOUT_DURATION_MINUTES * 60 + 1, [name], [IP_EXPIRE])

    r = post_login(client, name, PASSWORD, IP_EXPIRE)
    assert r.status_code == 200, r.json()
    assert "access_token" in r.json()


def test_successful_login_resets_failure_count(client, db):
    name = user("reset")
    create_user(db, name)
    for _ in range(4):
        attempt(client, db, name, "wrong-password", IP_RESET)
    assert lp.username_failures(db, name) == 4

    assert attempt(client, db, name, PASSWORD, IP_RESET).status_code == 200
    assert lp.username_failures(db, name) == 0

    assert attempt(client, db, name, "wrong-password", IP_RESET).status_code == 401
    assert lp.username_failures(db, name) == 1


# ---------------------------------------------------------------------
# 2. IP rate limiting
# ---------------------------------------------------------------------

def test_ip_blocked_after_ten_failures(client, db, monkeypatch):
    # Isolate this rule from the spraying/velocity auto-block
    monkeypatch.setattr(settings, "SPRAYING_USERNAME_THRESHOLD", 1000)
    monkeypatch.setattr(settings, "VELOCITY_THRESHOLD", 1000)
    names = [user(f"ipblock_{i}") for i in range(1, 6)]

    statuses = []
    for name in names:          # 5 usernames x 2 failures = 10 failures
        for _ in range(2):
            statuses.append(attempt(client, db, name, "wrong-password", IP_IPBLOCK).status_code)
    assert statuses[:9] == [401] * 9
    assert statuses[9] == 403

    block = block_service.get_active_block(db, "ip", IP_IPBLOCK)
    assert block is not None and block.source == "automatic"
    minutes_left = (block.expires_at - utcnow()).total_seconds() / 60
    assert settings.IP_BLOCK_DURATION_MINUTES - 1 < minutes_left <= settings.IP_BLOCK_DURATION_MINUTES
    assert db.query(SecurityAlert).filter(
        SecurityAlert.alert_type == "IP Blocked", SecurityAlert.source_ip == IP_IPBLOCK
    ).count() == 1

    r = post_login(client, names[0], PASSWORD, IP_IPBLOCK)
    assert r.status_code == 403
    assert r.json()["code"] == "IP_BLOCKED"


def test_general_rate_limit_per_minute(client, db):
    name = user("rate")
    limit = settings.IP_MAX_REQUESTS_PER_MINUTE

    # The first `limit` requests are processed (some rejected by the delay or
    # CAPTCHA rules, which still count as requests) but never rate-limited
    for _ in range(limit):
        assert post_login(client, name, "x", IP_RATE).json()["code"] != "RATE_LIMITED"
    r = post_login(client, name, "x", IP_RATE)
    assert r.status_code == 429
    assert r.json()["code"] == "RATE_LIMITED"
    assert 1 <= int(r.headers["Retry-After"]) <= 60

    # Further requests stay limited, and rejections by the limiter are not counted:
    # once the minute has passed the IP may try again
    assert post_login(client, name, "x", IP_RATE).json()["code"] == "RATE_LIMITED"
    travel(db, 61, [name], [IP_RATE])
    r = post_login(client, name, "x", IP_RATE)
    assert r.json().get("code") != "RATE_LIMITED"


# ---------------------------------------------------------------------
# 3. Progressive delay
# ---------------------------------------------------------------------

def test_backoff_sequence_is_exponential_and_capped():
    assert [lp.backoff_seconds(n) for n in range(0, 10)] == [0, 0, 1, 2, 4, 8, 16, 32, 60, 60]
    assert lp.backoff_seconds(500) == settings.BACKOFF_MAX_SECONDS


def test_progressive_delay_rejects_early_attempts(client, db):
    name = user("delay")
    create_user(db, name)

    assert post_login(client, name, "bad", IP_DELAY).status_code == 401
    second = post_login(client, name, "bad", IP_DELAY)
    assert second.status_code == 401
    assert second.json()["retry_after_seconds"] == 1

    # Immediate third attempt: rejected without checking the password
    early = post_login(client, name, PASSWORD, IP_DELAY)
    assert early.status_code == 429
    assert early.json()["code"] == "TOO_SOON"
    assert early.headers["Retry-After"] == "1"

    travel(db, 2, [name], [IP_DELAY])
    third = post_login(client, name, "bad", IP_DELAY)
    assert third.status_code == 401
    assert third.json()["retry_after_seconds"] == 2

    early = post_login(client, name, "bad", IP_DELAY)
    assert early.json()["code"] == "TOO_SOON"
    assert early.json()["retry_after_seconds"] == 2


# ---------------------------------------------------------------------
# 4. CAPTCHA
# ---------------------------------------------------------------------

def test_captcha_required_after_three_failures_and_validated(client, db):
    name = user("captcha")
    create_user(db, name)

    first_two = [attempt(client, db, name, "bad", IP_CAPTCHA) for _ in range(2)]
    assert all(not r.json()["captcha_required"] for r in first_two)
    third = attempt(client, db, name, "bad", IP_CAPTCHA)
    assert third.json()["captcha_required"] is True
    travel(db, 10, [name], [IP_CAPTCHA])  # past the progressive delay

    # Missing
    r = post_login(client, name, PASSWORD, IP_CAPTCHA)
    assert r.status_code == 400
    assert r.json()["code"] == "CAPTCHA_REQUIRED"
    assert r.json()["captcha_required"] is True

    # Wrong
    r = post_login(client, name, PASSWORD, IP_CAPTCHA,
                   captcha_id=get_captcha(client, IP_CAPTCHA), captcha_answer="WRONG")
    assert (r.status_code, r.json()["code"]) == (400, "CAPTCHA_INVALID")

    # Expired
    cid = get_captcha(client, IP_CAPTCHA)
    travel(db, settings.CAPTCHA_TTL_SECONDS + 1, [], [IP_CAPTCHA])
    r = post_login(client, name, PASSWORD, IP_CAPTCHA, captcha_id=cid, captcha_answer=CAPTCHA_TEXT)
    assert r.json()["code"] == "CAPTCHA_INVALID"

    # Reused: the first use (wrong password) consumes the challenge
    cid = get_captcha(client, IP_CAPTCHA)
    r = post_login(client, name, "bad", IP_CAPTCHA, captcha_id=cid, captcha_answer=CAPTCHA_TEXT)
    assert r.json()["code"] == "INVALID_CREDENTIALS"
    travel(db, 10, [name], [IP_CAPTCHA])
    r = post_login(client, name, PASSWORD, IP_CAPTCHA, captcha_id=cid, captcha_answer=CAPTCHA_TEXT)
    assert r.json()["code"] == "CAPTCHA_INVALID"

    # Correct, case-insensitive answer + correct password
    cid = get_captcha(client, IP_CAPTCHA)
    r = post_login(client, name, PASSWORD, IP_CAPTCHA, captcha_id=cid, captcha_answer=CAPTCHA_TEXT.lower())
    assert r.status_code == 200, r.json()

    # Only a hash of the answer is stored
    stored = db.get(CaptchaChallenge, cid)
    assert stored.answer_hash != CAPTCHA_TEXT and len(stored.answer_hash) == 64
    assert stored.used_at is not None


def test_captcha_endpoint_returns_png_image(client, db):
    body = client.get("/auth/captcha", headers={"X-Forwarded-For": IP_CAPTCHA}).json()
    assert body["image"].startswith("data:image/png;base64,")
    assert body["expires_in_seconds"] == settings.CAPTCHA_TTL_SECONDS


# ---------------------------------------------------------------------
# 5. IP blocklist
# ---------------------------------------------------------------------

def test_blocklisted_ip_rejected_on_login_and_register_only(client, db):
    name = user("blocklist")
    u = create_user(db, name)
    block_service.create_block(db, "ip", IP_BLOCKLIST, "test", "manual", None)

    r = post_login(client, name, PASSWORD, IP_BLOCKLIST)
    assert (r.status_code, r.json()["code"]) == (403, "IP_BLOCKED")
    assert r.json()["retry_after_seconds"] is None  # permanent

    r = client.post(
        "/auth/register",
        json={"username": "lp_test_xff", "email": "x@test.invalid", "password": PASSWORD},
        headers={"X-Forwarded-For": IP_BLOCKLIST},
    )
    assert (r.status_code, r.json()["code"]) == (403, "IP_BLOCKED")

    # Other endpoints are still reachable from the blocked IP
    headers = {"X-Forwarded-For": IP_BLOCKLIST, "Authorization": f"Bearer {create_access_token(u.id)}"}
    assert client.get("/auth/me", headers=headers).status_code == 200
    assert client.get("/security/blocks/active", headers=headers).status_code == 200


def test_spraying_auto_blocks_ip_for_24_hours(client, db):
    names = [user("spray_a"), user("spray_b"), user("spray_c")]
    responses = [attempt(client, db, n, "bad", IP_SPRAY) for n in names]
    assert responses[-1].status_code == 403
    block = block_service.get_active_block(db, "ip", IP_SPRAY)
    assert block is not None and block.source == "automatic"
    hours_left = (block.expires_at - utcnow()).total_seconds() / 3600
    assert settings.AUTO_BLOCK_DURATION_HOURS - 0.1 < hours_left <= settings.AUTO_BLOCK_DURATION_HOURS
    assert "Password Spraying" in block.reason


def test_auto_block_reapplied_while_alert_still_open(client, db):
    names = [user("spray_a"), user("spray_b"), user("spray_c")]
    for n in names:
        attempt(client, db, n, "bad", IP_SPRAY)
    first = block_service.get_active_block(db, "ip", IP_SPRAY)
    block_service.unblock(db, first)

    # Spraying condition still met and the alert is still open -> blocked again
    attempt(client, db, user("spray_d"), "bad", IP_SPRAY)
    second = block_service.get_active_block(db, "ip", IP_SPRAY)
    assert second is not None and second.id != first.id
    assert db.query(SecurityAlert).filter(
        SecurityAlert.alert_type == "Password Spraying", SecurityAlert.source_ip == IP_SPRAY
    ).count() == 1  # no duplicate detector alert


def test_loopback_is_exempt_from_automatic_block_only(db, monkeypatch):
    monkeypatch.setattr(settings, "AUTO_BLOCK_EXEMPT_LOOPBACK", True)
    assert lp.apply_detector_auto_block(db, "127.0.0.1", "Password Spraying", None) is None
    assert lp.apply_detector_auto_block(db, "::1", "High Login Velocity", None) is None
    # A non-loopback test IP is blocked normally
    assert lp.apply_detector_auto_block(db, IP_SPRAY, "Password Spraying", None) is not None


def test_forwarded_header_ignored_unless_demo_setting(db, monkeypatch):
    monkeypatch.setattr(settings, "DEMO_ALLOW_SIMULATED_IP", False)
    client = TestClient(app)
    started = utcnow()
    post_login(client, user("xff"), "bad", IP_ADMIN)
    event = db.query(LoginEvent).filter(LoginEvent.attempted_username == user("xff")).one()
    assert event.source_ip == "testclient"  # TestClient's own address, not the header
    # Remove any alert raised for TestClient's address during this test
    db.query(SecurityAlert).filter(
        SecurityAlert.source_ip == "testclient", SecurityAlert.detected_at >= started
    ).delete(synchronize_session=False)
    db.commit()


# ---------------------------------------------------------------------
# Common rules
# ---------------------------------------------------------------------

def test_blocked_attempts_do_not_count_as_failures(client, db):
    name = user("notcount")
    create_user(db, name)
    for _ in range(5):
        attempt(client, db, name, "bad", IP_NOTCOUNT)

    for _ in range(8):
        assert post_login(client, name, "bad", IP_NOTCOUNT).status_code == 423

    recorded = outcomes(db, name)
    assert recorded.count(("failed", None)) == 5
    assert recorded.count(("blocked", "ACCOUNT_LOCKED")) == 8
    assert lp.username_failures(db, name) == 0      # counting restarted at the lock
    assert lp.ip_failures(db, IP_NOTCOUNT) == 5     # blocked ones not added

    # The lock did not extend itself
    block = block_service.get_active_block(db, "account", name)
    assert (block.expires_at - block.created_at) == timedelta(minutes=settings.LOCKOUT_DURATION_MINUTES)


def test_unblock_and_blocklist_are_admin_only(client, db):
    analyst = create_user(db, user("analyst"))
    admin = create_user(db, user("admin"))
    make_admin.main([admin.username])
    db.refresh(admin)
    assert admin.role == "admin"

    as_analyst = {"Authorization": f"Bearer {create_access_token(analyst.id)}"}
    as_admin = {"Authorization": f"Bearer {create_access_token(admin.id)}"}

    body = {"ip": IP_ADMIN, "reason": "test block", "expires_in_minutes": 60}
    assert client.post("/security/blocklist", json=body, headers=as_analyst).status_code == 403
    r = client.post("/security/blocklist", json=body, headers=as_admin)
    assert r.status_code == 201
    block_id = r.json()["id"]
    assert r.json()["source"] == "manual"

    assert client.post(f"/security/blocks/{block_id}/unblock", headers=as_analyst).status_code == 403
    assert client.delete(f"/security/blocks/{block_id}", headers=as_analyst).status_code == 403

    r = client.post(f"/security/blocks/{block_id}/unblock", headers=as_admin)
    assert r.status_code == 200
    assert r.json()["unblocked_by"] == admin.id
    assert r.json()["unblocked_by_username"] == admin.username
    assert client.delete(f"/security/blocks/{block_id}", headers=as_admin).status_code == 409


def test_unblock_script_lifts_blocks(db):
    block_service.create_block(db, "ip", IP_ADMIN, "test", "manual", None)
    assert unblock_script.main(["--ip", IP_ADMIN]) == 0
    assert block_service.get_active_block(db, "ip", IP_ADMIN) is None


def test_login_attempt_endpoints(client, db):
    analyst = create_user(db, user("analyst"))
    headers = {"Authorization": f"Bearer {create_access_token(analyst.id)}"}
    post_login(client, user("ghost"), "bad", IP_GHOST)

    r = client.get("/security/login-attempts", params={"ip": IP_GHOST, "outcome": "failed"}, headers=headers)
    assert r.status_code == 200
    assert r.json()["total"] == 1
    assert r.json()["items"][0]["attempted_username"] == user("ghost")

    r = client.get("/security/login-attempts", params={"search": "lp_test_gho"}, headers=headers)
    assert r.json()["total"] >= 1

    r = client.get("/security/login-attempts/summary", headers=headers)
    assert r.status_code == 200
    assert r.json()["today"]["failed"] >= 1
    assert client.get("/security/settings", headers=headers).json()["lockout_max_failures"] == settings.LOCKOUT_MAX_FAILURES
