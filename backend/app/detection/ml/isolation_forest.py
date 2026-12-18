import math
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone
import uuid
import numpy as np
from sklearn.ensemble import IsolationForest

from app.models.event import SecurityEvent
from app.detection.deterministic.rules import shannon_entropy


class IsolationForestAnomalyDetector:
    """
    Unsupervised ML Anomaly Detection baseline using scikit-learn Isolation Forest.
    Evaluates multi-dimensional telemetry feature vectors without external API calls.
    """

    MODEL_NAME = "IsolationForestAnomalyDetector"
    MODEL_VERSION = "v1.0.0"
    FEATURE_NAMES = [
        "event_frequency",
        "failed_auth_ratio",
        "unique_dest_ports",
        "off_hours_flag",
        "command_entropy",
        "external_ip_flag",
        "high_severity_ratio",
    ]

    def __init__(self):
        self.model = IsolationForest(
            n_estimators=100,
            contamination=0.08,
            random_state=42,
            max_samples="auto",
        )
        self.is_fitted = False
        self._fit_baseline_distribution()

    def _fit_baseline_distribution(self):
        """
        Fit initial baseline distribution representing typical enterprise benign telemetry:
        - Low event burst
        - Zero/very low failed auth ratio
        - Standard enterprise destination ports (80, 443, 53)
        - Normal business hours
        - Low-entropy command lines
        - Predominantly internal traffic
        - Informational/Low severity
        """
        np.random.seed(42)
        n_samples = 300

        # Normal activity simulation
        event_freq = np.random.poisson(lam=2.5, size=n_samples)
        failed_auth = np.random.binomial(n=1, p=0.03, size=n_samples).astype(float)
        unique_ports = np.random.choice([1, 2, 3], p=[0.7, 0.2, 0.1], size=n_samples)
        off_hours = np.random.binomial(n=1, p=0.15, size=n_samples).astype(float)
        cmd_entropy = np.random.normal(loc=1.8, scale=0.4, size=n_samples)
        cmd_entropy = np.clip(cmd_entropy, 0.0, 3.5)
        ext_ip = np.random.binomial(n=1, p=0.25, size=n_samples).astype(float)
        high_sev = np.random.binomial(n=1, p=0.02, size=n_samples).astype(float)

        baseline_X = np.column_stack([
            event_freq,
            failed_auth,
            unique_ports,
            off_hours,
            cmd_entropy,
            ext_ip,
            high_sev,
        ])

        self.model.fit(baseline_X)
        self.is_fitted = True

    def extract_features(
        self, event: SecurityEvent, context_events: List[SecurityEvent]
    ) -> Tuple[np.ndarray, Dict[str, float]]:
        """
        Extract numeric feature vector from event and recent context window.
        """
        # Filter context events strictly to the target entity (user or host or source IP)
        entity_context = []
        target_u = (event.user or "").lower()
        target_h = (event.host or "").lower()
        target_ip = event.source_ip
        for c in (context_events or []):
            matches_entity = (
                (target_u and (c.user or "").lower() == target_u)
                or (target_h and (c.host or "").lower() == target_h)
                or (target_ip and c.source_ip == target_ip)
            )
            if matches_entity:
                entity_context.append(c)

        all_events = entity_context + [event]
        n_total = max(1, len(all_events))

        # 1. event_frequency
        event_frequency = float(len(all_events))

        # 2. failed_auth_ratio
        failed_count = sum(
            1 for e in all_events if e.event_type in ["authentication_failed", "logon_failed"] or e.action == "deny"
        )
        failed_auth_ratio = float(failed_count / n_total)

        # 3. unique_dest_ports
        ports = set()
        for e in all_events:
            if e.destination_port:
                ports.add(e.destination_port)
            elif (e.raw_event or {}).get("dest_port"):
                ports.add((e.raw_event or {})["dest_port"])
        unique_dest_ports = float(max(1, len(ports)))

        # 4. off_hours_flag (20:00 - 06:00 UTC or weekend)
        ev_time = event.timestamp or datetime.now(timezone.utc)
        is_weekend = ev_time.weekday() >= 5
        is_night = ev_time.hour < 6 or ev_time.hour >= 20
        off_hours_flag = 1.0 if (is_weekend or is_night) else 0.0

        # 5. command_entropy
        cmd = event.command_line or ""
        command_entropy = float(round(shannon_entropy(cmd), 2)) if cmd else 1.2

        # 6. external_ip_flag
        dest = event.destination_ip or ""
        if dest and not (dest.startswith("10.") or dest.startswith("192.168.") or dest.startswith("172.16.") or dest == "127.0.0.1"):
            external_ip_flag = 1.0
        else:
            external_ip_flag = 0.0

        # 7. high_severity_ratio
        high_count = sum(1 for e in all_events if (e.severity or "").upper() in ["HIGH", "CRITICAL"])
        high_severity_ratio = float(high_count / n_total)

        feature_dict = {
            "event_frequency": event_frequency,
            "failed_auth_ratio": round(failed_auth_ratio, 3),
            "unique_dest_ports": unique_dest_ports,
            "off_hours_flag": off_hours_flag,
            "command_entropy": command_entropy,
            "external_ip_flag": external_ip_flag,
            "high_severity_ratio": round(high_severity_ratio, 3),
        }

        vector = np.array([
            event_frequency,
            failed_auth_ratio,
            unique_dest_ports,
            off_hours_flag,
            command_entropy,
            external_ip_flag,
            high_severity_ratio,
        ]).reshape(1, -1)

        return vector, feature_dict

    def evaluate(
        self, event: SecurityEvent, context_events: Optional[List[SecurityEvent]] = None
    ) -> Dict[str, Any]:
        """
        Run Isolation Forest inference on event features.
        Returns evaluation dict with anomaly_score, prediction, features, confidence.
        """
        vector, feature_dict = self.extract_features(event, context_events or [])

        # raw decision function score: lower indicates more anomalous (e.g. < 0)
        raw_score = float(self.model.decision_function(vector)[0])
        pred = int(self.model.predict(vector)[0])  # -1 for anomaly, 1 for normal

        # Normalize score into [0.0, 1.0] continuous scale where 1.0 is extreme anomaly
        # Typically decision_function ranges from -0.3 (very anomalous) to +0.3 (normal)
        norm_score = float(np.clip(0.5 - (raw_score * 1.5), 0.0, 1.0))

        # Calibrated confidence
        if pred == -1:
            confidence = int(np.clip(60 + (norm_score * 35), 60, 95))
        else:
            confidence = int(np.clip((1.0 - norm_score) * 90, 50, 95))

        return {
            "anomaly_score": round(norm_score, 4),
            "raw_decision_score": round(raw_score, 4),
            "prediction": pred,
            "is_anomaly": pred == -1,
            "model_name": self.MODEL_NAME,
            "model_version": self.MODEL_VERSION,
            "features_used": feature_dict,
            "confidence": confidence,
            "timestamp": (event.timestamp or datetime.now(timezone.utc)).isoformat(),
        }

    def generate_alert_if_anomaly(
        self, event: SecurityEvent, context_events: Optional[List[SecurityEvent]] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Generate a disciplined, non-hyperbolic Alert if statistical anomaly detected.
        Guarded: Do NOT claim an ML prediction is malicious without human/rule corroboration.
        """
        result = self.evaluate(event, context_events)
        if not result["is_anomaly"] or result["anomaly_score"] < 0.65:
            return None

        primary_entity = (
            f"user:{event.user}" if event.user else (f"host:{event.host}" if event.host else f"ip:{event.source_ip}")
        )

        return {
            "alert_id": str(uuid.uuid4()),
            "title": f"[MEDIUM] Statistical Anomaly Detected: Elevated Telemetry Vector on {primary_entity}",
            "description": (
                f"Isolation Forest baseline flagged statistical anomaly (score={result['anomaly_score']}, confidence={result['confidence']}%). "
                f"Features of note: failed_auth_ratio={result['features_used']['failed_auth_ratio']}, "
                f"command_entropy={result['features_used']['command_entropy']}, "
                f"off_hours={result['features_used']['off_hours_flag']}. "
                "Requires analyst evaluation and correlation with deterministic indicators."
            ),
            "severity": "MEDIUM",
            "confidence": result["confidence"],
            "source": "ml_anomaly",
            "detection_rule": "ML_ANOMALY_ISOLATION_FOREST",
            "source_rule": "ML_ANOMALY_ISOLATION_FOREST",
            "entity_id": primary_entity,
            "entities": {
                "users": [event.user] if event.user else [],
                "hosts": [event.host] if event.host else [],
                "ips": [ip for ip in [event.source_ip, event.destination_ip] if ip],
                "processes": [event.process_name] if event.process_name else [],
            },
            "evidence": {
                "ml_inference": result,
                "matched_event_ids": [event.event_id] if event.event_id else [],
                "note": "Machine learning prediction indicates mathematical deviation from baseline; does not constitute autonomous confirmation of malice.",
            },
            "ml_score": result["anomaly_score"],
            "model_version": self.MODEL_VERSION,
            "status": "NEW",
            "timestamp": event.timestamp or datetime.now(timezone.utc),
        }


ml_detector = IsolationForestAnomalyDetector()
