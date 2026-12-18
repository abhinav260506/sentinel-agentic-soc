from typing import List, Optional
from sqlalchemy.orm import Session
from app.models.incident import Incident
from app.repositories.base import BaseRepository


class IncidentRepository(BaseRepository[Incident]):
    def __init__(self):
        super().__init__(Incident)

    def get_by_incident_id(self, db: Session, incident_id: str) -> Optional[Incident]:
        return db.query(Incident).filter(Incident.incident_id == incident_id).first()

    def get_by_id_or_incident_id(self, db: Session, identifier: str | int) -> Optional[Incident]:
        if isinstance(identifier, int) or (isinstance(identifier, str) and identifier.isdigit()):
            res = self.get(db, int(identifier))
            if res:
                return res
        return self.get_by_incident_id(db, str(identifier))

    def get_by_status(self, db: Session, status: str) -> List[Incident]:
        return db.query(Incident).filter(Incident.status == status).order_by(Incident.created_at.desc()).all()

    def get_by_severity(self, db: Session, severity: str) -> List[Incident]:
        return db.query(Incident).filter(Incident.severity == severity).order_by(Incident.created_at.desc()).all()

    def get_assigned_to(self, db: Session, user_id: int) -> List[Incident]:
        return db.query(Incident).filter(Incident.assigned_to_id == user_id).order_by(Incident.created_at.desc()).all()

    def filter_incidents(
        self,
        db: Session,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        priority: Optional[str] = None,
        assigned_to_id: Optional[int] = None,
        user: Optional[str] = None,
        host: Optional[str] = None,
        skip: int = 0,
        limit: int = 50,
    ) -> List[Incident]:
        query = db.query(Incident)

        if status:
            query = query.filter(Incident.status == status)
        if severity:
            query = query.filter(Incident.severity == severity)
        if priority:
            query = query.filter(Incident.priority == priority)
        if assigned_to_id is not None:
            query = query.filter(Incident.assigned_to_id == assigned_to_id)
        if host:
            query = query.filter(Incident.affected_assets.contains([host]))
        if user:
            query = query.filter(Incident.affected_users.contains([user]))

        return query.order_by(Incident.created_at.desc()).offset(skip).limit(limit).all()

    def count_incidents(
        self,
        db: Session,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        priority: Optional[str] = None,
    ) -> int:
        query = db.query(Incident)
        if status:
            query = query.filter(Incident.status == status)
        if severity:
            query = query.filter(Incident.severity == severity)
        if priority:
            query = query.filter(Incident.priority == priority)
        return query.count()


incident_repo = IncidentRepository()
