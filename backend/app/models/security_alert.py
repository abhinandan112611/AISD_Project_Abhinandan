"""Security alerts raised by detectors, the ML model and login protections."""

from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    ForeignKey
)
from sqlalchemy.sql import func

from app.database import Base


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)

    login_event_id = Column(
        Integer,
        ForeignKey("login_events.id"),
        nullable=True
    )

    alert_type = Column(String(100), nullable=False)

    description = Column(Text, nullable=False)

    risk_score = Column(Integer, nullable=False)

    severity = Column(String(20), nullable=False)

    source_ip = Column(String(45), nullable=True)

    status = Column(
        String(30),
        default="open",
        nullable=False
    )

    detected_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )
