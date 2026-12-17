"""Incident endpoints: create from an alert, list, view and update."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.incident import Incident
from app.models.security_alert import SecurityAlert
from app.schemas.incident import (
    IncidentCreate,
    IncidentUpdate,
    IncidentResponse,
)
from app.security.dependencies import get_current_user


router = APIRouter(
    prefix="/incidents",
    tags=["Incident Management"]
)


# --------------------------------------------------
# CREATE INCIDENT
# --------------------------------------------------

@router.post(
    "/",
    response_model=IncidentResponse,
    status_code=201,
    summary="Open an incident for an alert",
    description="One incident per alert.",
    responses={404: {"description": "Security alert not found"},
               409: {"description": "An incident already exists for this alert"}}
)
def create_incident(
    incident_data: IncidentCreate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    # Check whether the security alert exists
    alert = db.query(SecurityAlert).filter(
        SecurityAlert.id == incident_data.alert_id
    ).first()

    if not alert:
        raise HTTPException(
            status_code=404,
            detail="Security alert not found"
        )

    # Prevent duplicate incidents for the same alert
    existing_incident = db.query(Incident).filter(
        Incident.alert_id == incident_data.alert_id
    ).first()

    if existing_incident:
        raise HTTPException(
            status_code=409,
            detail="An incident already exists for this alert"
        )

    # Create new incident
    new_incident = Incident(
        alert_id=incident_data.alert_id,
        title=incident_data.title,
        description=incident_data.description,
        priority=incident_data.priority,
        status="open"
    )

    db.add(new_incident)
    db.commit()
    db.refresh(new_incident)

    return new_incident


# --------------------------------------------------
# GET ALL INCIDENTS
# --------------------------------------------------

@router.get(
    "/",
    response_model=list[IncidentResponse],
    summary="List incidents",
    description="All incidents, newest first."
)
def get_all_incidents(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    incidents = (
        db.query(Incident)
        .order_by(Incident.created_at.desc())
        .all()
    )

    return incidents


# --------------------------------------------------
# GET INCIDENT BY ID
# --------------------------------------------------

@router.get(
    "/{incident_id}",
    response_model=IncidentResponse,
    summary="Get one incident",
    responses={404: {"description": "Incident not found"}}
)
def get_incident_by_id(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    incident = db.query(Incident).filter(
        Incident.id == incident_id
    ).first()

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    return incident


# --------------------------------------------------
# UPDATE INCIDENT
# --------------------------------------------------

@router.patch(
    "/{incident_id}",
    response_model=IncidentResponse,
    summary="Update an incident",
    description="Change status and/or investigation notes. Setting status to resolved records resolved_at.",
    responses={404: {"description": "Incident not found"}}
)
def update_incident(
    incident_id: int,
    incident_data: IncidentUpdate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    incident = db.query(Incident).filter(
        Incident.id == incident_id
    ).first()

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    # Update status only if provided
    if incident_data.status is not None:

        incident.status = incident_data.status

        if incident_data.status == "resolved":
            if incident.resolved_at is None:
                incident.resolved_at = datetime.now(timezone.utc)
        else:
            incident.resolved_at = None

    # Update investigation notes only if provided
    if incident_data.investigation_notes is not None:
        incident.investigation_notes = (
            incident_data.investigation_notes
        )

    # Update modification timestamp
    incident.updated_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(incident)

    return incident
