from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
import uuid

from app.models.event import SecurityEvent
from app.models.alert import Alert
from app.detection.deterministic.rules import ALL_RULES, DetectionRule


class DeterministicDetectionEngine:
    def __init__(self, rules: Optional[List[DetectionRule]] = None):
        self.rules = rules or ALL_RULES

    def evaluate_event(
        self,
        event: SecurityEvent,
        context_events: Optional[List[SecurityEvent]] = None,
        db: Optional[Any] = None,
    ) -> List[Dict[str, Any]]:
        """
        Evaluate all deterministic rules against a single event with historical context.
        Returns a list of raw alert dictionaries ready for alert creation.
        """
        context = context_events or []
        detections = []

        for rule in self.rules:
            try:
                evidence = rule.evaluate(event, context)
                if evidence:
                    entities = {
                        "users": [event.user] if event.user else [],
                        "hosts": [event.host] if event.host else [],
                        "ips": [ip for ip in [event.source_ip, event.destination_ip] if ip],
                        "processes": [event.process_name] if event.process_name else [],
                    }
                    primary_entity = (
                        f"user:{event.user}"
                        if event.user
                        else (f"host:{event.host}" if event.host else f"ip:{event.source_ip}")
                    )

                    # Dynamic rule confidence tuning via continuous analyst feedback
                    effective_confidence = rule.confidence
                    if db:
                        try:
                            from app.services.feedback_service import feedback_service
                            effective_confidence = feedback_service.get_tuned_confidence(
                                db, rule.rule_id, rule.confidence
                            )
                        except Exception:
                            effective_confidence = rule.confidence

                    alert_dict = {
                        "alert_id": str(uuid.uuid4()),
                        "title": f"[{rule.severity}] {rule.name}",
                        "description": evidence.get("summary", rule.description),
                        "severity": evidence.get("recommended_severity", rule.severity),
                        "confidence": effective_confidence,
                        "source": "deterministic_rule",
                        "detection_rule": rule.rule_id,
                        "source_rule": rule.rule_id,
                        "entity_id": primary_entity,
                        "entities": entities,
                        "evidence": evidence,
                        "status": "NEW",
                        "timestamp": event.timestamp or datetime.now(timezone.utc),
                    }
                    detections.append(alert_dict)
            except Exception as e:
                # Defensive error isolation: one rule failure must never crash other detections
                continue

        return detections


deterministic_engine = DeterministicDetectionEngine()
