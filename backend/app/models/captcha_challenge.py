"""Server-side CAPTCHA challenges. Only a keyed hash of the answer is stored."""

from sqlalchemy import Column, String, DateTime
from sqlalchemy.sql import func

from app.database import Base


class CaptchaChallenge(Base):
    __tablename__ = "captcha_challenges"

    id = Column(String(36), primary_key=True)

    answer_hash = Column(String(64), nullable=False)

    client_ip = Column(String(45), nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

    expires_at = Column(DateTime(timezone=True), nullable=False)

    used_at = Column(DateTime(timezone=True), nullable=True)
