from typing import List, Optional, Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import or_
from app.models.threat_intel import ThreatIntelRecord
from app.repositories.base import BaseRepository


class ThreatIntelRepository(BaseRepository[ThreatIntelRecord]):
    def __init__(self):
        super().__init__(ThreatIntelRecord)

    def get_by_indicator(self, db: Session, indicator: str) -> Optional[ThreatIntelRecord]:
        return (
            db.query(ThreatIntelRecord)
            .filter(ThreatIntelRecord.indicator == indicator.strip())
            .first()
        )

    def get_by_type(
        self, db: Session, ioc_type: str, skip: int = 0, limit: int = 100
    ) -> List[ThreatIntelRecord]:
        return (
            db.query(ThreatIntelRecord)
            .filter(ThreatIntelRecord.ioc_type == ioc_type.lower())
            .offset(skip)
            .limit(limit)
            .all()
        )

    def bulk_enrich(self, db: Session, indicators: List[str]) -> List[ThreatIntelRecord]:
        cleaned = [ind.strip() for ind in indicators if ind and ind.strip()]
        if not cleaned:
            return []
        return (
            db.query(ThreatIntelRecord)
            .filter(ThreatIntelRecord.indicator.in_(cleaned))
            .all()
        )

    def search_records(
        self, db: Session, query_str: str, limit: int = 50
    ) -> List[ThreatIntelRecord]:
        term = f"%{query_str.strip()}%"
        return (
            db.query(ThreatIntelRecord)
            .filter(
                or_(
                    ThreatIntelRecord.indicator.ilike(term),
                    ThreatIntelRecord.threat_type.ilike(term),
                    ThreatIntelRecord.threat_actor.ilike(term),
                    ThreatIntelRecord.campaign.ilike(term),
                    ThreatIntelRecord.description.ilike(term),
                )
            )
            .limit(limit)
            .all()
        )

    def count_records(self, db: Session) -> int:
        return db.query(ThreatIntelRecord).count()


threat_intel_repo = ThreatIntelRepository()
