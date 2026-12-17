"""Security alert endpoints: list, view, create and change status."""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.security_alert import SecurityAlert
from app.schemas.security_alert import (
    SecurityAlertCreate,
    SecurityAlertResponse,
    AlertStatusUpdateResponse
)
from app.services.alert_service import create_security_alert
from app.security.dependencies import get_current_user


router = APIRouter(
    prefix="/alerts",
    tags=["Security Alerts"]
)


# =========================================
# GET ALL SECURITY ALERTS
# =========================================

@router.get(
    "/",
    response_model=list[SecurityAlertResponse],
    summary="List security alerts",
    description="Alerts newest first. Filter by severity and status; paginate with skip/limit."
)
def get_all_alerts(
    severity: Literal["low", "medium", "high", "critical"] | None = None,
    alert_status: Literal[
        "open", "investigating", "resolved", "false_positive"
    ] | None = Query(default=None, alias="status"),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    query = db.query(SecurityAlert)

    if severity:
        query = query.filter(
            SecurityAlert.severity == severity
        )

    if alert_status:
        query = query.filter(
            SecurityAlert.status == alert_status
        )

    alerts = (
        query
        .order_by(SecurityAlert.detected_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )

    return alerts


# =========================================
# GET ONE SECURITY ALERT
# =========================================

@router.get(
    "/{alert_id}",
    response_model=SecurityAlertResponse,
    summary="Get one security alert",
    responses={404: {"description": "Security alert not found"}}
)
def get_alert_by_id(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    alert = db.query(SecurityAlert).filter(
        SecurityAlert.id == alert_id
    ).first()

    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security alert not found"
        )

    return alert


# =========================================
# CREATE SECURITY ALERT
# =========================================

@router.post(
    "/",
    response_model=SecurityAlertResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a security alert manually",
    description="Alerts are normally created by the detectors; this endpoint adds one by hand."
)
def create_alert(
    alert_data: SecurityAlertCreate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    alert = create_security_alert(
        db=db,
        alert_type=alert_data.alert_type,
        description=alert_data.description,
        risk_score=alert_data.risk_score,
        severity=alert_data.severity,
        source_ip=alert_data.source_ip
    )

    return alert


# =========================================
# UPDATE ALERT STATUS
# =========================================

@router.patch(
    "/{alert_id}/status",
    response_model=AlertStatusUpdateResponse,
    summary="Change an alert's status",
    description="Pass the new status as the `new_status` query parameter.",
    responses={404: {"description": "Security alert not found"}}
)
def update_alert_status(
    alert_id: int,
    new_status: Literal[
        "open", "investigating", "resolved", "false_positive"
    ],
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    alert = db.query(SecurityAlert).filter(
        SecurityAlert.id == alert_id
    ).first()

    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security alert not found"
        )

    alert.status = new_status

    db.commit()
    db.refresh(alert)

    return {
        "message": "Security alert status updated successfully",
        "alert_id": alert.id,
        "status": alert.status
    }
