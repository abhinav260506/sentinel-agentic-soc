from typing import List, Dict, Any, Optional
from datetime import datetime, timezone, timedelta
from sqlalchemy.orm import Session

from app.models.event import SecurityEvent
from app.models.alert import Alert
from app.repositories.alert_repo import alert_repo
from app.repositories.event_repo import event_repo
from app.detection.deterministic.engine import deterministic_engine
from app.detection.ioc.engine import ioc_engine
from app.detection.behavioral.engine import behavioral_engine
from app.detection.ml.isolation_forest import ml_detector
from app.core.logging import get_logger

logger = get_logger(__name__)


class DetectionCoordinator:
    """
    Central Coordinator uniting all 4 detection layers:
    1. Layer 1 — Deterministic Rules
    2. Layer 2 — IOC Threat Intelligence Matching
    3. Layer 3 — Behavioral Sequence Correlation
    4. Layer 4 — Machine Learning Anomaly Detection
    """

    DEDUP_WINDOW_MINUTES = 5

    def __init__(self):
        self.deterministic = deterministic_engine
        self.ioc = ioc_engine
        self.behavioral = behavioral_engine
        self.ml = ml_detector

    def get_metadata(self) -> Dict[str, Any]:
        """Return comprehensive metadata for all detection layers."""
        rules_meta = [
            {
                "rule_id": r.rule_id,
                "name": r.name,
                "severity": r.severity,
                "confidence": r.confidence,
                "mitre_tactics": r.mitre_tactics,
                "mitre_techniques": r.mitre_techniques,
                "description": r.description,
            }
            for r in self.deterministic.rules
        ]

        return {
            "layer_1_deterministic": {
                "active_rules_count": len(rules_meta),
                "rules": rules_meta,
            },
            "layer_2_ioc": self.ioc.get_metadata(),
            "layer_3_behavioral": {
                "monitored_sequences": [
                    "BEHAVIORAL_COMPROMISE_CHAIN (Failed Auth -> Logon -> Process -> Network)",
                    "BEHAVIORAL_RANSOMWARE_SEQUENCE (Process -> Shadow Copy Invalidation -> C2)",
                    "BEHAVIORAL_EXFILTRATION_SEQUENCE (File Query -> Compression -> Egress)",
                ],
                "active_entity_states_tracked": len(self.behavioral.states),
            },
            "layer_4_machine_learning": {
                "model_name": self.ml.MODEL_NAME,
                "model_version": self.ml.MODEL_VERSION,
                "features_used": self.ml.FEATURE_NAMES,
                "is_fitted": self.ml.is_fitted,
            },
        }

    def _is_duplicate_alert(self, db: Session, rule_id: str, entity_id: Optional[str], event_time: datetime) -> bool:
        """Prevent alert flooding for the same rule and entity within the deduplication window."""
        if not entity_id:
            return False
        cutoff = event_time - timedelta(minutes=self.DEDUP_WINDOW_MINUTES)
        existing = (
            db.query(Alert)
            .filter(
                Alert.detection_rule == rule_id,
                Alert.entity_id == entity_id,
                Alert.timestamp >= cutoff,
            )
            .first()
        )
        return existing is not None

    def evaluate_event(
        self, db: Session, event: SecurityEvent, context_events: Optional[List[SecurityEvent]] = None
    ) -> List[Alert]:
        """
        Evaluate a single security event across all 4 detection layers.
        Persists and returns newly generated Alert database objects.
        """
        context = context_events
        if context is None:
            # Query recent 15 minutes of context for this host or user
            now = event.timestamp or datetime.now(timezone.utc)
            start = now - timedelta(minutes=15)
            context = (
                db.query(SecurityEvent)
                .filter(
                    SecurityEvent.timestamp >= start,
                    SecurityEvent.id != event.id,
                )
                .order_by(SecurityEvent.timestamp.asc())
                .limit(50)
                .all()
            )

        candidate_alerts: List[Dict[str, Any]] = []

        # 1. Layer 1 — Deterministic Rules
        candidate_alerts.extend(self.deterministic.evaluate_event(event, context))

        # 2. Layer 2 — IOC Matching
        candidate_alerts.extend(self.ioc.evaluate_event(event))

        # 3. Layer 3 — Behavioral Sequences
        candidate_alerts.extend(self.behavioral.evaluate_event(event, context))

        # 4. Layer 4 — Machine Learning Anomaly Detection
        ml_alert = self.ml.generate_alert_if_anomaly(event, context)
        if ml_alert:
            candidate_alerts.append(ml_alert)

        # Persist non-duplicate alerts
        created_alerts: List[Alert] = []
        for alert_dict in candidate_alerts:
            rule_id = alert_dict["detection_rule"]
            entity_id = alert_dict.get("entity_id")
            ev_time = alert_dict.get("timestamp") or datetime.now(timezone.utc)

            if not self._is_duplicate_alert(db, rule_id, entity_id, ev_time):
                db_alert = Alert(
                    alert_id=alert_dict["alert_id"],
                    title=alert_dict["title"],
                    description=alert_dict.get("description"),
                    severity=alert_dict["severity"],
                    confidence=alert_dict["confidence"],
                    source=alert_dict["source"],
                    detection_rule=rule_id,
                    source_rule=alert_dict.get("source_rule", rule_id),
                    entity_id=entity_id,
                    entities=alert_dict.get("entities", {}),
                    evidence=alert_dict.get("evidence", {}),
                    ml_score=alert_dict.get("ml_score"),
                    model_version=alert_dict.get("model_version"),
                    status="NEW",
                    timestamp=ev_time,
                )
                db.add(db_alert)
                created_alerts.append(db_alert)
                logger.info(f"Generated Alert [{db_alert.severity}] {db_alert.title} (rule={rule_id})")

        if created_alerts:
            db.commit()
            for al in created_alerts:
                db.refresh(al)

        return created_alerts

    def evaluate_batch(self, db: Session, events: List[SecurityEvent]) -> List[Alert]:
        """
        Evaluate a batch of security events chronologically.
        """
        all_created: List[Alert] = []
        sorted_events = sorted(events, key=lambda x: x.timestamp or datetime.min.replace(tzinfo=timezone.utc))

        context_window: List[SecurityEvent] = []
        for event in sorted_events:
            alerts = self.evaluate_event(db, event, context_events=context_window)
            all_created.extend(alerts)
            context_window.append(event)
            if len(context_window) > 100:
                context_window.pop(0)

        return all_created


detection_coordinator = DetectionCoordinator()
