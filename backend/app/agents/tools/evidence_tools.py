from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from app.models.event import SecurityEvent
from app.models.alert import Alert


def query_security_events(
    db: Session,
    host: Optional[str] = None,
    user: Optional[str] = None,
    limit: int = 20,
) -> List[Dict[str, Any]]:
    """Tool: Retrieve raw/normalized security events matching host or user."""
    query = db.query(SecurityEvent)
    if host:
        query = query.filter(SecurityEvent.host == host)
    if user:
        query = query.filter(SecurityEvent.user == user)
    events = query.order_by(SecurityEvent.timestamp.asc()).limit(limit).all()

    return [
        {
            "event_id": ev.event_id or str(ev.id),
            "timestamp": ev.timestamp.isoformat() if hasattr(ev.timestamp, "isoformat") else str(ev.timestamp),
            "event_type": ev.event_type,
            "source": ev.source,
            "host": ev.host,
            "user": ev.user,
            "process_name": ev.process_name,
            "command_line": ev.command_line,
            "source_ip": ev.source_ip,
            "destination_ip": ev.destination_ip,
        }
        for ev in events
    ]


def query_incident_alerts(
    db: Session,
    incident_id: int,
) -> List[Dict[str, Any]]:
    """Tool: Retrieve all correlated alerts for an incident."""
    alerts = db.query(Alert).filter(Alert.incident_id == incident_id).all()
    return [
        {
            "alert_id": a.alert_id or str(a.id),
            "title": a.title,
            "severity": a.severity,
            "rule": a.detection_rule,
            "confidence": a.confidence,
            "entities": a.entities or {},
            "evidence": a.evidence or {},
        }
        for a in alerts
    ]
