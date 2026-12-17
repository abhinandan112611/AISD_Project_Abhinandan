"""
Demo: run three password-guessing attacks against the RUNNING backend,
each from its own simulated IP, and print what the protections do.

    1. Brute force on one account      -> progressive delay, CAPTCHA, lockout
    2. Password spraying (many users)  -> automatic 24-hour IP block
    3. Rapid-fire requests             -> per-IP rate limit (429)

Requirements
    * backend\\.env contains DEMO_ALLOW_SIMULATED_IP=true and the backend
      was restarted after that change (otherwise the X-Forwarded-For header
      is ignored and every request would come from 127.0.0.1; the script
      notices this after one attempt and stops).
    * The backend is started with --no-proxy-headers (the normal start
      command), so only the app decides whether to trust the header.

Run from the backend folder:
    ..\\.venv\\Scripts\\python.exe scripts\\simulate_attacks.py
    ..\\.venv\\Scripts\\python.exe scripts\\simulate_attacks.py --base-url http://127.0.0.1:8000

Simulated IPs come from the documentation range 203.0.113.0/24 and are
picked at random each run, so earlier runs do not interfere.

About the CAPTCHA: a script cannot read the image, so when the server
asks for one this script plays the part of a human who solved it: it
writes a challenge with a known answer straight into the database (the
server stores only a keyed hash, so it cannot be read back). Nothing in
the server is bypassed.
"""

import argparse
import random
import sys
import time
import uuid
from datetime import timedelta
from pathlib import Path

import httpx

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from app.config import settings  # noqa: E402
from app.database import SessionLocal  # noqa: E402
from app.models.captcha_challenge import CaptchaChallenge  # noqa: E402
from app.models.login_event import LoginEvent  # noqa: E402
from app.security.captcha_service import hash_answer  # noqa: E402
from app.services import block_service  # noqa: E402
from app.services.block_service import utcnow  # noqa: E402


VICTIM = "demo_victim"
VICTIM_PASSWORD = "Victim-Pass-2026!"
SPRAY_USERNAMES = ["admin", "root", "jsmith", "mlopez", "backup"]
SPRAY_PASSWORD = "Summer2026!"
RATE_USERNAME = "demo_rate_user"
SOLVED_TEXT = "DEMO7"


def line(char="-"):
    print(char * 72)


def heading(number, title, ip):
    print()
    line("=")
    print(f" SCENARIO {number}: {title}")
    print(f" simulated attacker IP: {ip}")
    line("=")


def describe(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return f"HTTP {response.status_code}"
    if response.status_code == 200:
        return "200 OK - logged in"
    code = body.get("code", "")
    extra = []
    if body.get("retry_after_seconds"):
        extra.append(f"retry in {body['retry_after_seconds']}s")
    if body.get("captcha_required"):
        extra.append("CAPTCHA needed next")
    suffix = f" ({', '.join(extra)})" if extra else ""
    return f"{response.status_code} {code}{suffix}"


def solved_captcha(ip: str) -> dict:
    """Stand in for a human solving the CAPTCHA shown to `ip`."""
    challenge_id = str(uuid.uuid4())
    now = utcnow()
    db = SessionLocal()
    try:
        db.add(CaptchaChallenge(
            id=challenge_id,
            answer_hash=hash_answer(challenge_id, SOLVED_TEXT),
            client_ip=ip,
            created_at=now,
            expires_at=now + timedelta(seconds=settings.CAPTCHA_TTL_SECONDS),
        ))
        db.commit()
    finally:
        db.close()
    return {"captcha_id": challenge_id, "captcha_answer": SOLVED_TEXT}


class Attacker:
    def __init__(self, base_url: str, ip: str):
        self.ip = ip
        self.http = httpx.Client(
            base_url=base_url,
            headers={"X-Forwarded-For": ip, "User-Agent": "simulate_attacks.py"},
            timeout=30,
        )

    def login(self, username, password, **extra):
        return self.http.post("/auth/login", json={"username": username, "password": password, **extra})

    def register(self, username, password):
        return self.http.post("/auth/register", json={
            "username": username, "email": f"{username}@demo.invalid", "password": password,
        })


def verify_simulated_ip_works(ip: str, username: str) -> bool:
    db = SessionLocal()
    try:
        event = (
            db.query(LoginEvent)
            .filter(LoginEvent.attempted_username == username)
            .order_by(LoginEvent.id.desc())
            .first()
        )
        return event is not None and event.source_ip == ip
    finally:
        db.close()


def scenario_brute_force(base_url: str, ip: str, victim_ip: str) -> bool:
    heading(1, "Brute force on one account -> lockout", ip)
    attacker = Attacker(base_url, ip)
    victim = Attacker(base_url, victim_ip)

    # A fresh start for the demo account
    db = SessionLocal()
    try:
        lifted = block_service.unblock_matching(db, "account", VICTIM)
    finally:
        db.close()
    if lifted:
        print(f"(lifted {lifted} old lock on '{VICTIM}' from a previous run)")

    r = victim.register(VICTIM, VICTIM_PASSWORD)
    print(f"Register '{VICTIM}': {'created' if r.status_code == 201 else 'already exists'}")
    # The real user logs in normally first (this also resets old failure counts)
    r = victim.login(VICTIM, VICTIM_PASSWORD)
    print(f"Real user logs in from {victim_ip}: {describe(r)}")
    print(f"Guessing passwords for '{VICTIM}'...")
    line()

    extra = {}
    for guess_number in range(1, 30):
        r = attacker.login(VICTIM, f"guess-{guess_number}", **extra)
        extra = {}
        print(f"  attempt {guess_number:>2}: {describe(r)}")

        if guess_number == 1 and not verify_simulated_ip_works(ip, VICTIM):
            print()
            print("STOPPED: the backend ignored the simulated IP (X-Forwarded-For).")
            print("Set DEMO_ALLOW_SIMULATED_IP=true in backend\\.env, restart the backend")
            print("and run this script again. Nothing was blocked (1 failed attempt only).")
            return False

        code = r.json().get("code")
        if code == "ACCOUNT_LOCKED":
            break
        if code == "TOO_SOON" or (code == "INVALID_CREDENTIALS" and r.json().get("retry_after_seconds")):
            wait = r.json()["retry_after_seconds"]
            print(f"             progressive delay: waiting {wait}s before the next guess")
            time.sleep(wait)
        if r.json().get("captcha_required"):
            print("             CAPTCHA required: simulating a human solving it")
            extra = solved_captcha(ip)

    line()
    r = attacker.login(VICTIM, VICTIM_PASSWORD)
    print(f"  CORRECT password while locked: {describe(r)}")
    print("  -> the password is not even checked while the account is locked.")
    return True


def scenario_spraying(base_url: str, ip: str):
    heading(2, "Password spraying (one password, many usernames) -> IP blocklist", ip)
    attacker = Attacker(base_url, ip)
    print(f"Trying password '{SPRAY_PASSWORD}' against several usernames...")
    line()
    for username in SPRAY_USERNAMES:
        r = attacker.login(username, SPRAY_PASSWORD)
        print(f"  {username:<8}: {describe(r)}")
        if r.json().get("code") == "IP_BLOCKED":
            break
    line()
    r = attacker.register("demo_spray_new", "Another-Pass-1!")
    print(f"  Register from the same IP: {describe(r)}")
    print(f"  -> {ip} is on the blocklist for {settings.AUTO_BLOCK_DURATION_HOURS} hours "
          f"(login and register only).")


def scenario_rate_limit(base_url: str, ip: str):
    heading(3, "Rapid-fire requests -> per-IP rate limit", ip)
    attacker = Attacker(base_url, ip)
    total = settings.IP_MAX_REQUESTS_PER_MINUTE + 5
    print(f"Sending {total} login requests as fast as possible "
          f"(limit: {settings.IP_MAX_REQUESTS_PER_MINUTE} per minute)...")
    line()
    username = f"{RATE_USERNAME}_{random.randint(1000, 9999)}"
    first_limited = None
    counts = {}
    previous = None
    repeated = 0
    for i in range(1, total + 1):
        r = attacker.login(username, "x")
        code = r.json().get("code", "OK")
        counts[code] = counts.get(code, 0) + 1
        if code == "RATE_LIMITED" and first_limited is None:
            first_limited = i
        # Print only when the response type changes, to keep the output short
        if code == previous:
            repeated += 1
            continue
        if repeated:
            print(f"             ... same response {repeated} more time(s)")
        repeated = 0
        previous = code
        marker = "  <- limit reached" if i == first_limited else ""
        print(f"  request {i:>2}: {describe(r)}{marker}")
    if repeated:
        print(f"             ... same response {repeated} more time(s)")
    line()
    print("  Responses: " + ", ".join(f"{code} x{n}" for code, n in counts.items()))
    if first_limited:
        print(f"  -> request {first_limited} onward got 429 RATE_LIMITED until the minute passes.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Simulate password-guessing attacks against the running backend.")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    args = parser.parse_args(argv)

    try:
        httpx.get(f"{args.base_url}/health", timeout=5).raise_for_status()
    except httpx.HTTPError:
        print(f"The backend is not reachable at {args.base_url}. Start it first.")
        return 1

    if not settings.DEMO_ALLOW_SIMULATED_IP:
        print("Note: backend\\.env does not set DEMO_ALLOW_SIMULATED_IP=true.")
        print("The script will check after the first request whether the backend trusts simulated IPs.")

    ips = [f"203.0.113.{n}" for n in random.sample(range(10, 250), 4)]

    if not scenario_brute_force(args.base_url, ips[0], ips[3]):
        return 2
    scenario_spraying(args.base_url, ips[1])
    scenario_rate_limit(args.base_url, ips[2])

    print()
    line("=")
    print(" DONE. Open the app and look at:")
    print("   Login Activity  - every attempt above, with outcome and reason")
    print("   Blocked         - the locked account and the blocked IP")
    print("   Security Alerts - Brute Force, Account Locked, Password Spraying, IP Blocked")
    print(" To lift the demo blocks:")
    print(f"   ..\\.venv\\Scripts\\python.exe -m app.scripts.unblock --username {VICTIM}")
    print(f"   ..\\.venv\\Scripts\\python.exe -m app.scripts.unblock --ip {ips[1]}")
    line("=")
    return 0


if __name__ == "__main__":
    sys.exit(main())
