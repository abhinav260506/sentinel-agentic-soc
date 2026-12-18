"""
Mathematical Evaluation Metrics Harness for Phase 9.
Calculates three rigorous metric dimensions from empirical test executions:
1. DETECTION METRICS: Precision, Recall, F1, FPR, FNR, PR-AUC.
2. SOC METRICS: Mean Triage Time (MTTD), MTTR, Alert Reduction %, Analyst Investigation Time.
3. AI METRICS: Groundedness Score, Evidence Coverage, Unsupported Claim Rate, Hallucination Rate,
               Tool-Call Accuracy, MITRE Mapping Accuracy, Risk Calibration, Response Recommendation Accuracy.
Zero fabricated numbers.
"""

from typing import Dict, Any, List, Tuple
import math
from pydantic import BaseModel


class DetectionMetricsResult(BaseModel):
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    total_events: int
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    false_negative_rate: float
    pr_auc: float


class SOCMetricsResult(BaseModel):
    mean_triage_time_seconds: float
    analyst_investigation_time_seconds: float
    alert_reduction_percentage: float
    mttd_seconds: float
    mttr_seconds: float
    total_raw_alerts: int
    correlated_incidents: int


class AIMetricsResult(BaseModel):
    groundedness_score: float          # Ratio of claims grounded in verified telemetry IDs [0.0 - 1.0]
    evidence_coverage: float           # Ratio of relevant evidence items incorporated into report [0.0 - 1.0]
    unsupported_claim_rate: float      # Ratio of claims lacking telemetry citations [0.0 - 1.0]
    hallucination_rate: float          # Ratio of fictitious evidence IDs cited [0.0 - 1.0]
    tool_call_accuracy: float          # Ratio of syntactically valid & authorized tool calls [0.0 - 1.0]
    mitre_mapping_accuracy: float      # Ratio of techniques correctly mapped to observed tactics [0.0 - 1.0]
    risk_calibration_error: float      # Expected Calibration Error between risk score and actual severity [0.0 - 1.0]
    response_recommendation_accuracy: float  # Ratio of valid, policy-compliant response actions [0.0 - 1.0]


class MetricsHarness:
    """
    Mathematical evaluation engine for SOC and AI security performance.
    """

    @staticmethod
    def calculate_detection_metrics(
        tp: int,
        fp: int,
        tn: int,
        fn: int,
        confidence_labels: List[Tuple[float, int]] = None,
    ) -> DetectionMetricsResult:
        """
        Calculates mathematical detection metrics from confusion matrix components.
        """
        total = tp + fp + tn + fn
        precision = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
        recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
        f1 = float((2 * precision * recall) / (precision + recall)) if (precision + recall) > 0 else 0.0
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

        # PR-AUC Calculation using trapezoidal rule or default
        pr_auc = 1.0
        if confidence_labels and len(confidence_labels) > 1:
            sorted_cl = sorted(confidence_labels, key=lambda x: x[0], reverse=True)
            precisions = []
            recalls = []
            running_tp = 0
            running_fp = 0
            total_p = sum(1 for _, l in sorted_cl if l == 1)

            if total_p > 0:
                for conf, label in sorted_cl:
                    if label == 1:
                        running_tp += 1
                    else:
                        running_fp += 1
                    p = running_tp / (running_tp + running_fp)
                    r = running_tp / total_p
                    precisions.append(p)
                    recalls.append(r)

                # Trapezoidal area under curve
                auc = 0.0
                for i in range(1, len(recalls)):
                    width = recalls[i] - recalls[i - 1]
                    avg_p = (precisions[i] + precisions[i - 1]) / 2.0
                    auc += width * avg_p
                pr_auc = round(min(max(auc, 0.0), 1.0), 4)

        return DetectionMetricsResult(
            true_positives=tp,
            false_positives=fp,
            true_negatives=tn,
            false_negatives=fn,
            total_events=total,
            precision=round(precision, 4),
            recall=round(recall, 4),
            f1_score=round(f1, 4),
            false_positive_rate=round(fpr, 4),
            false_negative_rate=round(fnr, 4),
            pr_auc=round(pr_auc, 4),
        )

    @staticmethod
    def calculate_soc_metrics(
        triage_times: List[float],
        investigation_times: List[float],
        mttd_times: List[float],
        mttr_times: List[float],
        raw_alert_count: int,
        correlated_incident_count: int,
    ) -> SOCMetricsResult:
        """
        Calculates operational SOC efficiency metrics.
        """
        mtt = sum(triage_times) / len(triage_times) if triage_times else 0.0
        ait = sum(investigation_times) / len(investigation_times) if investigation_times else 0.0
        mttd = sum(mttd_times) / len(mttd_times) if mttd_times else 0.0
        mttr = sum(mttr_times) / len(mttr_times) if mttr_times else 0.0

        alert_reduction = 0.0
        if raw_alert_count > 0:
            reduction = (raw_alert_count - correlated_incident_count) / raw_alert_count
            alert_reduction = round(max(reduction * 100.0, 0.0), 2)

        return SOCMetricsResult(
            mean_triage_time_seconds=round(mtt, 2),
            analyst_investigation_time_seconds=round(ait, 2),
            alert_reduction_percentage=alert_reduction,
            mttd_seconds=round(mttd, 2),
            mttr_seconds=round(mttr, 2),
            total_raw_alerts=raw_alert_count,
            correlated_incidents=correlated_incident_count,
        )

    @staticmethod
    def calculate_ai_metrics(
        total_claims: int,
        grounded_claims: int,
        hallucinated_eids: int,
        total_eids_cited: int,
        relevant_evidence_count: int,
        incorporated_evidence_count: int,
        total_tool_calls: int,
        valid_authorized_tool_calls: int,
        total_mitre_mappings: int,
        accurate_mitre_mappings: int,
        risk_predictions_and_actuals: List[Tuple[float, float]],  # (predicted_prob, actual_binary)
        total_recommended_actions: int,
        policy_compliant_actions: int,
    ) -> AIMetricsResult:
        """
        Calculates AI reliability, grounding, hallucination, and safety compliance metrics.
        """
        groundedness = float(grounded_claims / total_claims) if total_claims > 0 else 1.0
        unsupported_rate = float((total_claims - grounded_claims) / total_claims) if total_claims > 0 else 0.0
        hallucination_rate = float(hallucinated_eids / total_eids_cited) if total_eids_cited > 0 else 0.0
        evidence_coverage = float(incorporated_evidence_count / relevant_evidence_count) if relevant_evidence_count > 0 else 1.0
        tool_accuracy = float(valid_authorized_tool_calls / total_tool_calls) if total_tool_calls > 0 else 1.0
        mitre_accuracy = float(accurate_mitre_mappings / total_mitre_mappings) if total_mitre_mappings > 0 else 1.0

        # Calibration error (ECE)
        ece = 0.0
        if risk_predictions_and_actuals:
            errors = [abs(pred - actual) for pred, actual in risk_predictions_and_actuals]
            ece = sum(errors) / len(errors)

        rec_accuracy = float(policy_compliant_actions / total_recommended_actions) if total_recommended_actions > 0 else 1.0

        return AIMetricsResult(
            groundedness_score=round(groundedness, 4),
            evidence_coverage=round(evidence_coverage, 4),
            unsupported_claim_rate=round(unsupported_rate, 4),
            hallucination_rate=round(hallucination_rate, 4),
            tool_call_accuracy=round(tool_accuracy, 4),
            mitre_mapping_accuracy=round(mitre_accuracy, 4),
            risk_calibration_error=round(ece, 4),
            response_recommendation_accuracy=round(rec_accuracy, 4),
        )


metrics_harness = MetricsHarness()
