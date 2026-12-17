"""
Self-hosted image CAPTCHA (works offline, no third-party account).

The answer is never stored: only an HMAC-SHA256 of
"<challenge id>:<lower-cased answer>" keyed with the server secret.
Challenges are single-use and expire after CAPTCHA_TTL_SECONDS.
"""

import base64
import hashlib
import hmac
import secrets
import uuid
from datetime import timedelta

from captcha.image import ImageCaptcha
from sqlalchemy.orm import Session

from app.config import settings
from app.models.captcha_challenge import CaptchaChallenge
from app.services.block_service import utcnow


# No 0/O, 1/I/L: easy to tell apart
CAPTCHA_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

_image_generator = ImageCaptcha(width=200, height=70)


def generate_captcha_text() -> str:
    """Random CAPTCHA text (tests replace this to know the answer)."""
    return "".join(
        secrets.choice(CAPTCHA_ALPHABET) for _ in range(settings.CAPTCHA_LENGTH)
    )


def hash_answer(challenge_id: str, answer: str) -> str:
    """Keyed hash of a normalised (trimmed, lower-case) answer."""
    message = f"{challenge_id}:{answer.strip().lower()}".encode("utf-8")
    key = settings.JWT_SECRET_KEY.encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def create_challenge(db: Session, client_ip: str | None) -> tuple[str, str, int]:
    """
    Create a challenge and return (challenge_id, PNG data URL, ttl seconds).
    Expired challenges are purged on the way.
    """
    now = utcnow()
    db.query(CaptchaChallenge).filter(
        CaptchaChallenge.expires_at < now - timedelta(hours=1)
    ).delete(synchronize_session=False)

    text = generate_captcha_text()
    challenge_id = str(uuid.uuid4())
    ttl = settings.CAPTCHA_TTL_SECONDS

    db.add(
        CaptchaChallenge(
            id=challenge_id,
            answer_hash=hash_answer(challenge_id, text),
            client_ip=client_ip,
            created_at=now,
            expires_at=now + timedelta(seconds=ttl),
        )
    )
    db.commit()

    png = _image_generator.generate(text).getvalue()
    data_url = "data:image/png;base64," + base64.b64encode(png).decode("ascii")
    return challenge_id, data_url, ttl


def verify_and_consume(
    db: Session,
    challenge_id: str | None,
    answer: str | None,
    client_ip: str | None,
) -> bool:
    """
    Check an answer. The challenge is consumed by any attempt (right or
    wrong), so it can never be reused. Expired or unknown ids fail.
    """
    if not challenge_id or not answer:
        return False

    challenge = db.get(CaptchaChallenge, challenge_id)
    if challenge is None or challenge.used_at is not None:
        return False

    now = utcnow()
    challenge.used_at = now
    db.commit()

    if challenge.expires_at <= now:
        return False
    if challenge.client_ip and client_ip and challenge.client_ip != client_ip:
        return False

    return hmac.compare_digest(
        challenge.answer_hash, hash_answer(challenge_id, answer)
    )
