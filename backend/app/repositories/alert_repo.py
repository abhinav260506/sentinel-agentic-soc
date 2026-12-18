from typing import List, Optional
from sqlalchemy.orm import Session
from sqlalchemy import or_
from app.models.alert import Alert
from app.schemas.alert import AlertFilter
from app.repositories.base import BaseRepository


class AlertRepository(BaseRepository[Alert]):
    def __init__(self):
        super().__init__(Alert)

    def get_by_alert_id(self, db: Session, alert_id: str) -> Optional[Alert]:
        return db.query(Alert).filter(Alert.alert_id == alert_id).first()

    def get_by_id_or_alert_id(self, db: Session, identifier: str) -> Optional[Alert]:
        # If numeric string, check id first, then alert_id
        if identifier.isdigit():
            alert = db.query(Alert).filter(Alert.id == int(identifier)).first()
            if alert:
                return alert
        return db.query(Alert).filter(Alert.alert_id == identifier).first()

    def get_by_severity(self, db: Session, severity: str) -> List[Alert]:
        return db.query(Alert).filter(Alert.severity == severity.upper()).all()

    def get_by_status(self, db: Session, status: str) -> List[Alert]:
        return db.query(Alert).filter(Alert.status == status.upper()).all()

    def get_uncorrelated(self, db: Session) -> List[Alert]:
        return db.query(Alert).filter(Alert.incident_id.is_(None)).all()

    def get_by_incident_id(self, db: Session, incident_id: str) -> List[Alert]:
        return db.query(Alert).filter(Alert.incident_id == incident_id).all()


    def filter_alerts(self, db: Session, filter_params: AlertFilter) -> List[Alert]:
        query = db.query(Alert)

        if filter_params.severity:
            query = query.filter(Alert.severity == filter_params.severity.upper())
        if filter_params.status:
            status_val = filter_params.status.value if hasattr(filter_params.status, "value") else str(filter_params.status)
            query = query.filter(Alert.status == status_val.upper())
        if filter_params.source:
            query = query.filter(Alert.source == filter_params.source)
        if filter_params.detection_type:
            query = query.filter(
                or_(
                    Alert.source == filter_params.detection_type,
                    Alert.detection_rule.ilike(f"%{filter_params.detection_type}%"),
                )
            )
        if filter_params.detection_rule:
            query = query.filter(
                or_(
                    Alert.detection_rule == filter_params.detection_rule,
                    Alert.source_rule == filter_params.detection_rule,
                )
            )
        if filter_params.min_confidence is not None:
            query = query.filter(Alert.confidence >= filter_params.min_confidence)
        if filter_params.max_confidence is not None:
            query = query.filter(Alert.confidence <= filter_params.max_confidence)

        if filter_params.host:
            host_pattern = f"%{filter_params.host}%"
            query = query.filter(
                or_(
                    Alert.entity_id.ilike(host_pattern),
                    Alert.title.ilike(host_pattern),
                    Alert.description.ilike(host_pattern),
                )
            )
        if filter_params.user:
            user_pattern = f"%{filter_params.user}%"
            query = query.filter(
                or_(
                    Alert.entity_id.ilike(user_pattern),
                    Alert.title.ilike(user_pattern),
                    Alert.description.ilike(user_pattern),
                )
            )
        if filter_params.mitre_technique:
            tech_pattern = f"%{filter_params.mitre_technique}%"
            query = query.filter(
                or_(
                    Alert.detection_rule.ilike(tech_pattern),
                    Alert.title.ilike(tech_pattern),
                    Alert.description.ilike(tech_pattern),
                )
            )
        if filter_params.entity:
            # Match against entity_id or title
            pattern = f"%{filter_params.entity}%"
            query = query.filter(
                or_(
                    Alert.entity_id.ilike(pattern),
                    Alert.title.ilike(pattern),
                    Alert.description.ilike(pattern),
                )
            )
        if filter_params.start_time:
            query = query.filter(Alert.timestamp >= filter_params.start_time)
        if filter_params.end_time:
            query = query.filter(Alert.timestamp <= filter_params.end_time)

        return (
            query.order_by(Alert.timestamp.desc())
            .offset(filter_params.skip)
            .limit(filter_params.limit)
            .all()
        )

    def count_alerts(self, db: Session, filter_params: Optional[AlertFilter] = None) -> int:
        query = db.query(Alert)
        if filter_params:
            if filter_params.severity:
                query = query.filter(Alert.severity == filter_params.severity.upper())
            if filter_params.status:
                status_val = filter_params.status.value if hasattr(filter_params.status, "value") else str(filter_params.status)
                query = query.filter(Alert.status == status_val.upper())
            if filter_params.source:
                query = query.filter(Alert.source == filter_params.source)
        return query.count()


alert_repo = AlertRepository()
