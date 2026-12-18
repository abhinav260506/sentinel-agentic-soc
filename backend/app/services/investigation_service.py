import time
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Union
from sqlalchemy.orm import Session
from app.models.incident import Incident
from app.models.investigation import Investigation
from app.repositories.incident_repo import incident_repo
from app.repositories.investigation_repo import investigation_repo
from app.services.audit_service import audit_service
from app.agents.graph import investigation_graph
from app.agents.state import InvestigationState
from app.core.exceptions import EntityNotFoundException
from app.core.logging import get_logger

logger = get_logger(__name__)


class InvestigationService:
    @staticmethod
    def start_investigation(
        db: Session,
        incident_identifier: Union[str, int],
        actor_id: Optional[int] = None,
        client_ip: Optional[str] = None,
    ) -> Investigation:
        """
        Launches the autonomous multi-agent investigation workflow over an incident.
        Executes LangGraph state machine across all 8 specialized agents.
        """
        incident = incident_repo.get_by_id_or_incident_id(db, incident_identifier)
        if not incident:
            raise EntityNotFoundException("Incident", str(incident_identifier))

        start_time = time.time()
        logger.info(f"Starting autonomous agentic investigation for incident {incident.incident_id} (id={incident.id})")

        # Collect evidence IDs from alerts and events
        alerts = list(incident.alerts or [])
        known_evidence_ids = []
        for a in alerts:
            al_id = a.alert_id or str(a.id)
            known_evidence_ids.append(al_id)
            if a.evidence and isinstance(a.evidence, dict):
                ev_ids = a.evidence.get("matched_event_ids", [])
                if isinstance(ev_ids, list):
                    known_evidence_ids.extend([str(x) for x in ev_ids])

        # Prepare initial state
        initial_state: InvestigationState = {
            "incident_id": incident.id,
            "incident_uid": incident.incident_id,
            "incident_data": {
                "id": incident.id,
                "incident_id": incident.incident_id,
                "title": incident.title,
                "summary": incident.summary,
                "severity": incident.severity,
                "priority": incident.priority,
                "affected_assets": incident.affected_assets or [],
                "affected_users": incident.affected_users or [],
                "indicators": incident.indicators or [],
                "techniques": incident.techniques or [],
                "evidence": incident.evidence or {},
            },
            "evidence_pool": {
                "alert_count": len(alerts),
                "alerts": [
                    {
                        "alert_id": a.alert_id or str(a.id),
                        "title": a.title,
                        "severity": a.severity,
                        "rule": a.detection_rule,
                        "entities": a.entities or {},
                    }
                    for a in alerts
                ],
            },
            "known_evidence_ids": list(set(known_evidence_ids)),
            "hypotheses": [],
            "findings": [],
            "threat_intel": {},
            "mitre_mapping": [],
            "evidence_validation": {},
            "risk_assessment": {},
            "final_report": {},
            "trace": [],
            "budget_usage": {
                "tokens_used": 0,
                "tool_calls_count": 0,
                "iterations": 0,
                "start_epoch": time.time(),
            },
            "current_step": "start",
            "next_agent": "supervisor",
            "is_complete": False,
            "error": None,
        }

        # Log audit action
        audit_service.log_action(
            db,
            action="INVESTIGATION_LAUNCHED",
            resource_type="incident",
            resource_id=incident.incident_id,
            user_id=actor_id,
            ip_address=client_ip,
            details={"initial_evidence_count": len(known_evidence_ids)},
        )

        # Execute LangGraph Multi-Agent Investigation StateGraph
        final_state = investigation_graph.invoke(initial_state)
        execution_time_ms = (time.time() - start_time) * 1000.0

        # Persist Investigation Record
        inv_record = Investigation(
            incident_id=incident.id,
            status="COMPLETED" if final_state.get("is_complete") else "FAILED",
            hypotheses=final_state.get("hypotheses", []),
            findings=final_state.get("findings", []),
            threat_intel=final_state.get("threat_intel", {}),
            mitre_mapping=final_state.get("mitre_mapping", []),
            evidence_validation=final_state.get("evidence_validation", {}),
            risk_assessment=final_state.get("risk_assessment", {}),
            final_report=final_state.get("final_report", {}),
            trace=final_state.get("trace", []),
            budget_usage=final_state.get("budget_usage", {}),
            completed_at=datetime.now(timezone.utc),
            execution_time_ms=round(execution_time_ms, 2),
        )

        db.add(inv_record)

        # Update Incident status to INVESTIGATING if OPEN
        if incident.status in ["OPEN", "NEW"]:
            incident.status = "INVESTIGATING"

        db.commit()
        db.refresh(inv_record)

        audit_service.log_action(
            db,
            action="INVESTIGATION_COMPLETED",
            resource_type="investigation",
            resource_id=inv_record.investigation_id,
            user_id=actor_id,
            ip_address=client_ip,
            details={
                "incident_id": incident.incident_id,
                "execution_time_ms": execution_time_ms,
                "trace_steps": len(inv_record.trace),
                "findings_count": len(inv_record.findings),
            },
        )

        logger.info(
            f"Completed investigation {inv_record.investigation_id} for {incident.incident_id} in {execution_time_ms:.1f}ms "
            f"({len(inv_record.trace)} trace steps, {len(inv_record.findings)} findings)"
        )
        return inv_record

    @staticmethod
    def get_investigation(db: Session, identifier: Union[str, int]) -> Investigation:
        inv = investigation_repo.get_by_id_or_investigation_id(db, identifier)
        if not inv:
            raise EntityNotFoundException("Investigation", str(identifier))
        return inv

    @staticmethod
    def get_latest_for_incident(db: Session, incident_identifier: Union[str, int]) -> Investigation:
        incident = incident_repo.get_by_id_or_incident_id(db, incident_identifier)
        if not incident:
            raise EntityNotFoundException("Incident", str(incident_identifier))
        inv = investigation_repo.get_latest_for_incident(db, incident.id)
        if not inv:
            raise EntityNotFoundException("Investigation for Incident", str(incident_identifier))
        return inv

    @staticmethod
    def get_trace(db: Session, identifier: Union[str, int]) -> List[Dict[str, Any]]:
        inv = InvestigationService.get_investigation(db, identifier)
        return inv.trace or []

    @staticmethod
    def approve_recommendations(
        db: Session,
        identifier: Union[str, int],
        actor_id: Optional[int] = None,
        client_ip: Optional[str] = None,
    ) -> Investigation:
        inv = InvestigationService.get_investigation(db, identifier)
        rep = dict(inv.final_report or {})
        rep["analyst_review_status"] = "APPROVED"
        inv.final_report = rep
        db.commit()
        db.refresh(inv)

        audit_service.log_action(
            db,
            action="INVESTIGATION_APPROVED",
            resource_type="investigation",
            resource_id=inv.investigation_id,
            user_id=actor_id,
            ip_address=client_ip,
            details={"status": "APPROVED"},
        )
        return inv


investigation_service = InvestigationService()
