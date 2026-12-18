import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.models.feedback import AnalystFeedback
from app.models.alert import Alert
from app.models.incident import Incident

logger = logging.getLogger(__name__)


class FeedbackTuningService:
    """
    Manages continuous human-in-the-loop analyst feedback and computes
    dynamic confidence tuning weights for detection rules and agent reasoning.
    """

    # Multipliers for confidence adjustment per feedback signal
    FP_PENALTY_STEP = 0.06
    TP_REWARD_STEP = 0.03
    MIN_RULE_CONFIDENCE = 0.20
    MAX_RULE_CONFIDENCE = 0.99

    def record_feedback(
        self,
        db: Session,
        target_type: str,
        target_id: str,
        feedback_type: str,
        original_value: Optional[str] = None,
        adjusted_value: str = "",
        rule_id: Optional[str] = None,
        notes: Optional[str] = None,
        analyst_username: str = "analyst",
        analyst_id: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> AnalystFeedback:
        """
        Record a new analyst feedback entry and compute its tuning impact.
        """
        target_type = target_type.upper()
        feedback_type = feedback_type.upper()

        # If rule_id was not explicitly supplied, attempt to infer it from Alert
        resolved_rule_id = rule_id
        if not resolved_rule_id and target_type == "ALERT":
            alert = db.query(Alert).filter(Alert.alert_id == target_id).first()
            if alert:
                resolved_rule_id = alert.detection_rule or alert.source_rule

        # Calculate confidence delta for this specific feedback event
        delta = 0.0
        if feedback_type == "FALSE_POSITIVE":
            delta = -self.FP_PENALTY_STEP
        elif feedback_type == "TRUE_POSITIVE":
            delta = self.TP_REWARD_STEP
        elif feedback_type == "RISK_SCORE_ADJUSTMENT" and original_value and adjusted_value:
            try:
                orig_score = float(original_value)
                adj_score = float(adjusted_value)
                delta = (adj_score - orig_score) / 100.0 * 0.05
            except ValueError:
                delta = 0.0

        feedback = AnalystFeedback(
            analyst_id=analyst_id,
            analyst_username=analyst_username,
            target_type=target_type,
            target_id=str(target_id),
            rule_id=resolved_rule_id,
            feedback_type=feedback_type,
            original_value=str(original_value) if original_value is not None else None,
            adjusted_value=str(adjusted_value),
            confidence_delta=round(delta, 4),
            notes=notes,
            metadata_json=metadata or {},
        )
        db.add(feedback)
        db.commit()
        db.refresh(feedback)
        logger.info(
            f"Analyst feedback recorded: [{feedback_type}] for {target_type} {target_id} "
            f"by {analyst_username} (rule={resolved_rule_id}, delta={delta})"
        )
        return feedback

    def get_tuned_confidence(
        self, db: Session, rule_id: str, base_confidence: float
    ) -> float:
        """
        Calculate dynamically tuned confidence for a detection rule based on historical feedback.
        """
        if not rule_id:
            return base_confidence

        feedback_records = (
            db.query(AnalystFeedback)
            .filter(AnalystFeedback.rule_id == rule_id)
            .all()
        )

        if not feedback_records:
            return base_confidence

        fp_count = sum(1 for f in feedback_records if f.feedback_type == "FALSE_POSITIVE")
        tp_count = sum(1 for f in feedback_records if f.feedback_type in ["TRUE_POSITIVE", "BENIGN_POSITIVE"])

        # Tuned confidence adjustment
        net_delta = (tp_count * self.TP_REWARD_STEP) - (fp_count * self.FP_PENALTY_STEP)
        tuned = base_confidence + net_delta

        return max(self.MIN_RULE_CONFIDENCE, min(self.MAX_RULE_CONFIDENCE, round(tuned, 3)))

    def get_tuning_statistics(self, db: Session) -> Dict[str, Any]:
        """
        Aggregate continuous tuning statistics across all rules and models.
        """
        all_feedback = db.query(AnalystFeedback).all()
        total_count = len(all_feedback)

        fp_count = sum(1 for f in all_feedback if f.feedback_type == "FALSE_POSITIVE")
        tp_count = sum(1 for f in all_feedback if f.feedback_type == "TRUE_POSITIVE")
        risk_overrides = sum(1 for f in all_feedback if f.feedback_type == "RISK_SCORE_ADJUSTMENT")

        # Aggregate rule-level adjustments
        rule_stats: Dict[str, Dict[str, Any]] = {}
        for f in all_feedback:
            r = f.rule_id or "UNASSIGNED"
            if r not in rule_stats:
                rule_stats[r] = {"fp": 0, "tp": 0, "net_delta": 0.0, "total_signals": 0}
            rule_stats[r]["total_signals"] += 1
            if f.feedback_type == "FALSE_POSITIVE":
                rule_stats[r]["fp"] += 1
                rule_stats[r]["net_delta"] -= self.FP_PENALTY_STEP
            elif f.feedback_type == "TRUE_POSITIVE":
                rule_stats[r]["tp"] += 1
                rule_stats[r]["net_delta"] += self.TP_REWARD_STEP

        for r, stats in rule_stats.items():
            stats["net_delta"] = round(stats["net_delta"], 3)
            fp_rate = stats["fp"] / stats["total_signals"] if stats["total_signals"] > 0 else 0.0
            stats["fp_rate"] = round(fp_rate, 2)

        return {
            "total_feedback_signals": total_count,
            "false_positives_flagged": fp_count,
            "true_positives_confirmed": tp_count,
            "risk_score_overrides": risk_overrides,
            "overall_fp_rate": round(fp_count / total_count, 3) if total_count > 0 else 0.0,
            "rule_tuning_stats": rule_stats,
            "tuning_policy": {
                "fp_penalty_step": self.FP_PENALTY_STEP,
                "tp_reward_step": self.TP_REWARD_STEP,
                "min_confidence": self.MIN_RULE_CONFIDENCE,
                "max_confidence": self.MAX_RULE_CONFIDENCE,
            },
        }


feedback_service = FeedbackTuningService()
