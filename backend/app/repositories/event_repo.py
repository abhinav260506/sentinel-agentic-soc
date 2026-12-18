from typing import List, Optional
from sqlalchemy.orm import Session
from app.models.event import SecurityEvent
from app.repositories.base import BaseRepository
from app.schemas.event import SecurityEventFilter


class SecurityEventRepository(BaseRepository[SecurityEvent]):
    def __init__(self):
        super().__init__(SecurityEvent)

    def get_by_event_id(self, db: Session, event_id: str) -> Optional[SecurityEvent]:
        return db.query(SecurityEvent).filter(SecurityEvent.event_id == event_id).first()

    def get_by_dedup_hash(self, db: Session, dedup_hash: str) -> Optional[SecurityEvent]:
        return db.query(SecurityEvent).filter(SecurityEvent.dedup_hash == dedup_hash).first()

    def filter_events(self, db: Session, *, filter_params: SecurityEventFilter) -> List[SecurityEvent]:
        query = db.query(SecurityEvent)
        if filter_params.event_type:
            query = query.filter(SecurityEvent.event_type == filter_params.event_type)
        if filter_params.source:
            query = query.filter(SecurityEvent.source == filter_params.source)
        if filter_params.host:
            query = query.filter(SecurityEvent.host.ilike(f"%{filter_params.host}%"))
        if filter_params.user:
            query = query.filter(SecurityEvent.user.ilike(f"%{filter_params.user}%"))
        if filter_params.source_ip:
            query = query.filter(SecurityEvent.source_ip == filter_params.source_ip)
        if filter_params.destination_ip:
            query = query.filter(
                (SecurityEvent.destination_ip == filter_params.destination_ip)
                | (SecurityEvent.dest_ip == filter_params.destination_ip)
            )
        if filter_params.trust_level:
            query = query.filter(SecurityEvent.trust_level == filter_params.trust_level.value)
        if filter_params.severity:
            query = query.filter(SecurityEvent.severity == filter_params.severity.upper())
        if filter_params.start_time:
            query = query.filter(SecurityEvent.timestamp >= filter_params.start_time)
        if filter_params.end_time:
            query = query.filter(SecurityEvent.timestamp <= filter_params.end_time)

        return query.order_by(SecurityEvent.timestamp.desc()).offset(filter_params.offset).limit(filter_params.limit).all()

    def count_events(self, db: Session, *, filter_params: SecurityEventFilter) -> int:
        query = db.query(SecurityEvent)
        if filter_params.event_type:
            query = query.filter(SecurityEvent.event_type == filter_params.event_type)
        if filter_params.source:
            query = query.filter(SecurityEvent.source == filter_params.source)
        if filter_params.host:
            query = query.filter(SecurityEvent.host.ilike(f"%{filter_params.host}%"))
        if filter_params.user:
            query = query.filter(SecurityEvent.user.ilike(f"%{filter_params.user}%"))
        if filter_params.trust_level:
            query = query.filter(SecurityEvent.trust_level == filter_params.trust_level.value)
        return query.count()


event_repo = SecurityEventRepository()
