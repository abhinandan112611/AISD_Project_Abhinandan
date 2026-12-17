# CyberGuard: Cyber Threat Detection Platform

A web app that watches login activity, detects password-guessing attacks, and helps analysts investigate them.

## Features

- **Rule-based detectors:** brute force, password spraying, high login velocity and account takeover.
- **Machine learning:** an Isolation Forest model flags unusual login behaviour.
- **Five login protections**, checked before the password:
  1. **Account lockout:** 5 failures lock the username for 30 min. This applies to non-existent usernames too.
  2. **IP rate limiting:** 10 failures in 5 min block the IP for 30 min. There's also a limit of 20 login requests per minute per IP.
  3. **Progressive delay:** 1 s, 2 s, 4 s … up to 60 s between failed attempts. Early attempts are rejected; the server never sleeps.
  4. **CAPTCHA:** a self-hosted image CAPTCHA after 3 failures. Answers are single-use, expire after 5 min and are stored hashed.
  5. **IP blocklist:** IPs are blocked for 24 h automatically on password spraying or high login velocity, and admins can add or remove IPs by hand.
- **Security alerts and incidents:** alerts from the detectors and protections, and incident tracking.
- **Login Activity page:** every attempt (successful, failed or blocked), with filters, search and summary cards.
- **Blocked page:** locked accounts and blocked IPs with a live countdown, block history, and admin-only unblock and blocklist controls.
- **Settings page:** the protection limits currently in force, read-only.

All limits are settings in `backend/app/config.py` and can be overridden in `backend/.env` (see `.env.example`).

## Tech stack

- **Backend:** Python 3.12, FastAPI, SQLAlchemy, Alembic, PostgreSQL, scikit-learn, python-jose (JWT), passlib/bcrypt, captcha.
- **Frontend:** React 19, Vite, axios, Recharts and lucide-react, with a light theme defined in CSS variables.

## Setup (Windows)

Requires Python 3.12, Node.js and PostgreSQL. Run these commands from the project root.

```powershell
# 1. Backend libraries
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r backend\requirements.txt

# 2. Configuration: copy, then edit DB_* values and set a long random JWT_SECRET_KEY
copy backend\.env.example backend\.env

# 3. Database (user must match DB_USER in .env)
& "C:\Program Files\PostgreSQL\17\bin\createdb.exe" -h localhost -U postgres -O <DB_USER> cyber_threat_db

# 4. Train the ML model (from the backend folder)
cd backend
..\.venv\Scripts\python.exe -m app.ml.train_model
cd ..

# 5. Frontend libraries
cd frontend
npm install
cd ..
```

## Run

Open two terminals. Tables are created and migrated automatically when the backend starts.

```powershell
# Backend: http://127.0.0.1:8000 (API docs at /docs)
cd backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers

# Frontend: http://localhost:5173
cd frontend
npm run dev
```

Keep `--no-proxy-headers`. Without it, uvicorn trusts `X-Forwarded-For` from localhost, so local callers could fake their IP.

## Admin and unblocking

Run these from the `backend` folder:

```powershell
..\.venv\Scripts\python.exe -m app.scripts.make_admin <username>      # then log out and back in
..\.venv\Scripts\python.exe -m app.scripts.unblock --list
..\.venv\Scripts\python.exe -m app.scripts.unblock --all              # or --ip 127.0.0.1 / --username <name>
```

Admins can also unblock accounts and IPs, and add IPs to the blocklist, on the **Blocked** page.

## Tests and demo

Run these from the `backend` folder:

```powershell
..\.venv\Scripts\python.exe -m pytest -q
```

The tests use the database configured in `.env`, but only create and delete their own test users and documentation IPs (192.0.2.x, 198.51.100.x, 203.0.113.x).

To run the attack demo:
1. Set `DEMO_ALLOW_SIMULATED_IP=true` in `backend\.env` and restart the backend.
2. Run:
   ```powershell
   ..\.venv\Scripts\python.exe scripts\simulate_attacks.py
   ```
3. Set the value back to `false` afterwards.

The script simulates a brute-force attack ending in lockout, password spraying ending in an IP block, and rapid requests that hit the rate limit, each from its own simulated IP.
