from typing import List, Optional, Union
from sqlalchemy.orm import Session
from app.models.investigation import Investigation
from app.repositories.base import BaseRepository


class InvestigationRepository(BaseRepository[Investigation]):
    def __init__(self):
        super().__init__(Investigation)

    def get_by_investigation_id(self, db: Session, investigation_id: str) -> Optional[Investigation]:
        return db.query(Investigation).filter(Investigation.investigation_id == investigation_id).first()

    def get_by_id_or_investigation_id(self, db: Session, identifier: Union[str, int]) -> Optional[Investigation]:
        if isinstance(identifier, int) or (isinstance(identifier, str) and identifier.isdigit()):
            res = self.get(db, int(identifier))
            if res:
                return res
        return self.get_by_investigation_id(db, str(identifier))

    def get_latest_for_incident(self, db: Session, incident_id: int) -> Optional[Investigation]:
        return (
            db.query(Investigation)
            .filter(Investigation.incident_id == incident_id)
            .order_by(Investigation.created_at.desc())
            .first()
        )

    def list_for_incident(self, db: Session, incident_id: int) -> List[Investigation]:
        return (
            db.query(Investigation)
            .filter(Investigation.incident_id == incident_id)
            .order_by(Investigation.created_at.desc())
            .all()
        )


investigation_repo = InvestigationRepository()
