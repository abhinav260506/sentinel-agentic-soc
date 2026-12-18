import uuid
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any, Union
from sqlalchemy.orm import Session
from app.repositories.incident_repo import incident_repo
from app.models.incident import Incident
from app.models.alert import Alert
from app.schemas.incident import IncidentCreate, IncidentUpdate
from app.core.exceptions import EntityNotFoundException
from app.services.audit_service import audit_service
from app.correlation.engine import correlation_engine
from app.correlation.graph_builder import graph_builder
from app.correlation.timeline_builder import timeline_builder


class IncidentService:
    @staticmethod
    def get_incident(db: Session, identifier: Union[str, int]) -> Incident:
        incident = incident_repo.get_by_id_or_incident_id(db, identifier)
        if not incident:
            raise EntityNotFoundException("Incident", str(identifier))
        return incident

    @staticmethod
    def list_incidents(
        db: Session,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        priority: Optional[str] = None,
        user: Optional[str] = None,
        host: Optional[str] = None,
        assigned_to_id: Optional[int] = None,
        skip: int = 0,
        limit: int = 50,
    ) -> List[Incident]:
        return incident_repo.filter_incidents(
            db,
            status=status,
            severity=severity,
            priority=priority,
            user=user,
            host=host,
            assigned_to_id=assigned_to_id,
            skip=skip,
            limit=limit,
        )

    @staticmethod
    def create_incident(
        db: Session,
        incident_in: IncidentCreate,
        actor_id: Optional[int] = None,
        client_ip: Optional[str] = None,
    ) -> Incident:
        incident = incident_repo.create(db, obj_in=incident_in)
        audit_service.log_action(
            db,
            action="INCIDENT_CREATED",
            resource_type="incident",
            resource_id=incident.incident_id,
            user_id=actor_id,
            ip_address=client_ip,
            details={"title": incident.title, "severity": incident.severity, "risk_score": incident.risk_score},
        )
        return incident

    @staticmethod
    def update_incident(
        db: Session,
        identifier: Union[str, int],
        incident_in: IncidentUpdate,
        actor_id: Optional[int] = None,
        client_ip: Optional[str] = None,
    ) -> Incident:
        incident = IncidentService.get_incident(db, identifier)
        updated_incident = incident_repo.update(db, db_obj=incident, obj_in=incident_in)
        audit_service.log_action(
            db,
            action="INCIDENT_UPDATED",
            resource_type="incident",
            resource_id=incident.incident_id,
            user_id=actor_id,
            ip_address=client_ip,
            details=incident_in.model_dump(exclude_unset=True),
        )
        return updated_incident

    @staticmethod
    def update_status(
        db: Session,
        identifier: Union[str, int],
        new_status: str,
        actor_id: Optional[int] = None,
        client_ip: Optional[str] = None,
    ) -> Incident:
        incident = IncidentService.get_incident(db, identifier)
        old_status = incident.status
        incident.status = new_status
        if new_status in ["RESOLVED", "CLOSED"]:
            incident.closed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(incident)

        audit_service.log_action(
            db,
            action="INCIDENT_STATUS_TRANSITION",
            resource_type="incident",
            resource_id=incident.incident_id,
            user_id=actor_id,
            ip_address=client_ip,
            details={"old_status": old_status, "new_status": new_status},
        )
        return incident

    @staticmethod
    def update_verdict(
        db: Session,
        identifier: Union[str, int],
        verdict: str,
        notes: Optional[str] = None,
        actor_id: Optional[int] = None,
        client_ip: Optional[str] = None,
    ) -> Incident:
        incident = IncidentService.get_incident(db, identifier)
        old_verdict = incident.analyst_verdict
        incident.analyst_verdict = verdict
        if notes:
            new_note = {
                "id": str(uuid.uuid4()),
                "author": f"user_id_{actor_id}" if actor_id else "analyst",
                "text": f"Verdict set to {verdict}: {notes}",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            notes_list = list(incident.analyst_notes or [])
            notes_list.append(new_note)
            incident.analyst_notes = notes_list

        db.commit()
        db.refresh(incident)

        audit_service.log_action(
            db,
            action="INCIDENT_VERDICT_UPDATED",
            resource_type="incident",
            resource_id=incident.incident_id,
            user_id=actor_id,
            ip_address=client_ip,
            details={"old_verdict": old_verdict, "new_verdict": verdict, "notes": notes},
        )
        return incident

    @staticmethod
    def add_analyst_note(
        db: Session,
        identifier: Union[str, int],
        text: str,
        author_username: str,
        actor_id: Optional[int] = None,
        client_ip: Optional[str] = None,
    ) -> Incident:
        incident = IncidentService.get_incident(db, identifier)
        new_note = {
            "id": str(uuid.uuid4()),
            "author": author_username,
            "text": text,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        notes_list = list(incident.analyst_notes or [])
        notes_list.append(new_note)
        incident.analyst_notes = notes_list
        db.commit()
        db.refresh(incident)

        audit_service.log_action(
            db,
            action="INCIDENT_NOTE_ADDED",
            resource_type="incident",
            resource_id=incident.incident_id,
            user_id=actor_id,
            ip_address=client_ip,
            details={"author": author_username, "note_length": len(text)},
        )
        return incident

    @staticmethod
    def correlate_alerts(
        db: Session,
        alerts: Optional[List[Alert]] = None,
        actor_id: Optional[int] = None,
        client_ip: Optional[str] = None,
    ) -> List[Incident]:
        """
        Executes deterministic multi-factor correlation over alerts.
        If alerts are not provided, finds all active alerts in db.
        """
        if alerts is None:
            alerts = db.query(Alert).all()

        incidents = correlation_engine.correlate_alerts(db, alerts)

        audit_service.log_action(
            db,
            action="ALERT_CORRELATION_EXECUTED",
            resource_type="incident",
            resource_id="batch",
            user_id=actor_id,
            ip_address=client_ip,
            details={"alerts_processed": len(alerts), "incidents_created_or_updated": len(incidents)},
        )
        return incidents

    @staticmethod
    def get_timeline(db: Session, identifier: Union[str, int]) -> List[Dict[str, Any]]:
        incident = IncidentService.get_incident(db, identifier)
        if incident.attack_timeline:
            return incident.attack_timeline
        alerts = list(incident.alerts)
        return timeline_builder.build_timeline(alerts)

    @staticmethod
    def get_graph(db: Session, identifier: Union[str, int]) -> Dict[str, Any]:
        incident = IncidentService.get_incident(db, identifier)
        if incident.attack_graph and incident.attack_graph.get("nodes"):
            return incident.attack_graph
        alerts = list(incident.alerts)
        return graph_builder.build_graph(incident.incident_id, incident.title, alerts)

    @staticmethod
    def get_related_alerts(db: Session, identifier: Union[str, int]) -> List[Alert]:
        incident = IncidentService.get_incident(db, identifier)
        return list(incident.alerts)

    @staticmethod
    def get_related_entities(db: Session, identifier: Union[str, int]) -> Dict[str, Any]:
        incident = IncidentService.get_incident(db, identifier)
        return {
            "incident_id": incident.incident_id,
            "affected_assets": incident.affected_assets or [],
            "affected_users": incident.affected_users or [],
            "indicators": incident.indicators or [],
            "techniques": incident.techniques or [],
            "blast_radius": incident.blast_radius or {},
        }


incident_service = IncidentService()
