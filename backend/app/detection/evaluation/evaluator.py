from typing import List, Dict, Any, Tuple
from datetime import datetime, timezone, timedelta
import numpy as np

from app.models.event import SecurityEvent
from app.scenarios.catalog import get_synthetic_scenarios
from app.normalizers.pipeline import pipeline
from app.detection.deterministic.engine import deterministic_engine
from app.detection.ioc.engine import ioc_engine
from app.detection.behavioral.engine import behavioral_engine
from app.detection.ml.isolation_forest import ml_detector


def generate_benign_telemetry() -> List[Dict[str, Any]]:
    """
    Generate ground-truth clean, routine enterprise background telemetry.
    These events represent authorized, non-malicious daily activity.
    """
    now = datetime.now(timezone.utc) - timedelta(hours=2)
    benign_events = [
        # Routine logins during business hours
        {"source": "windows_security", "EventID": 4624, "TargetUserName": "bob_finance", "Computer": "FIN-WKSTN-02.corp.internal", "IpAddress": "10.0.1.15", "timestamp": (now + timedelta(minutes=1)).isoformat()},
        {"source": "windows_security", "EventID": 4624, "TargetUserName": "charlie_hr", "Computer": "HR-WKSTN-05.corp.internal", "IpAddress": "10.0.1.22", "timestamp": (now + timedelta(minutes=3)).isoformat()},
        {"source": "windows_security", "EventID": 4624, "TargetUserName": "david_it", "Computer": "IT-WKSTN-12.corp.internal", "IpAddress": "10.0.1.30", "timestamp": (now + timedelta(minutes=5)).isoformat()},
        
        # Routine web browsing and internal DNS resolutions
        {"source": "core_dns", "client_ip": "10.0.1.15", "query": "intranet.corp.internal", "record_type": "A", "status": "NOERROR", "timestamp": (now + timedelta(minutes=7)).isoformat()},
        {"source": "core_dns", "client_ip": "10.0.1.22", "query": "google.com", "record_type": "A", "status": "NOERROR", "timestamp": (now + timedelta(minutes=9)).isoformat()},
        {"source": "core_dns", "client_ip": "10.0.1.30", "query": "github.com", "record_type": "A", "status": "NOERROR", "timestamp": (now + timedelta(minutes=11)).isoformat()},
        {"source": "core_dns", "client_ip": "10.0.1.15", "query": "portal.office.com", "record_type": "A", "status": "NOERROR", "timestamp": (now + timedelta(minutes=13)).isoformat()},
        {"source": "core_dns", "client_ip": "10.0.1.22", "query": "slack.com", "record_type": "A", "status": "NOERROR", "timestamp": (now + timedelta(minutes=15)).isoformat()},

        # Standard non-malicious processes
        {"source": "crowdstrike_edr", "ComputerName": "FIN-WKSTN-02.corp.internal", "UserName": "bob_finance", "Image": "excel.exe", "CommandLine": "excel.exe C:\\Users\\bob\\Q3_Forecast.xlsx", "timestamp": (now + timedelta(minutes=17)).isoformat()},
        {"source": "crowdstrike_edr", "ComputerName": "HR-WKSTN-05.corp.internal", "UserName": "charlie_hr", "Image": "chrome.exe", "CommandLine": "chrome.exe https://workday.corp.internal", "timestamp": (now + timedelta(minutes=19)).isoformat()},
        {"source": "crowdstrike_edr", "ComputerName": "IT-WKSTN-12.corp.internal", "UserName": "david_it", "Image": "code.exe", "CommandLine": "code.exe C:\\Projects\\InternalPortal", "timestamp": (now + timedelta(minutes=21)).isoformat()},
        {"source": "crowdstrike_edr", "ComputerName": "SRV-FILE-01.corp.internal", "UserName": "svc_backup", "Image": "robocopy.exe", "CommandLine": "robocopy.exe D:\\Shares E:\\Backups /E /ZB /R:3", "timestamp": (now + timedelta(minutes=23)).isoformat()},

        # Normal outbound HTTPS traffic
        {"source": "palo_alto_fw", "src_ip": "10.0.1.15", "dst_ip": "142.250.190.46", "dst_port": 443, "proto": "tcp", "action": "allow", "bytes_out": 4200, "bytes_in": 18500, "timestamp": (now + timedelta(minutes=25)).isoformat()},
        {"source": "palo_alto_fw", "src_ip": "10.0.1.22", "dst_ip": "140.82.121.4", "dst_port": 443, "proto": "tcp", "action": "allow", "bytes_out": 5100, "bytes_in": 32000, "timestamp": (now + timedelta(minutes=27)).isoformat()},
        {"source": "palo_alto_fw", "src_ip": "10.0.1.30", "dst_ip": "52.96.166.130", "dst_port": 443, "proto": "tcp", "action": "allow", "bytes_out": 8300, "bytes_in": 94000, "timestamp": (now + timedelta(minutes=29)).isoformat()},

        # Occasional normal typo login failure (isolated 1 failure, immediately followed by success)
        {"source": "windows_security", "EventID": 4625, "TargetUserName": "emma_ops", "Computer": "OPS-WKSTN-01.corp.internal", "IpAddress": "10.0.1.40", "timestamp": (now + timedelta(minutes=31)).isoformat()},
        {"source": "windows_security", "EventID": 4624, "TargetUserName": "emma_ops", "Computer": "OPS-WKSTN-01.corp.internal", "IpAddress": "10.0.1.40", "timestamp": (now + timedelta(minutes=32)).isoformat()},

        # Standard cloud API read calls
        {"source": "aws_cloudtrail", "eventName": "DescribeInstances", "userIdentity": {"userName": "terraform-runner"}, "sourceIPAddress": "10.0.0.5", "action": "DescribeInstances", "timestamp": (now + timedelta(minutes=34)).isoformat()},
        {"source": "aws_cloudtrail", "eventName": "GetCallerIdentity", "userIdentity": {"userName": "analyst-app"}, "sourceIPAddress": "10.0.0.6", "action": "GetCallerIdentity", "timestamp": (now + timedelta(minutes=36)).isoformat()},
    ]
    return benign_events


class DetectionEvaluator:
    """
    Computes true mathematical evaluation metrics across ground-truth datasets.
    Zero fabrication of scores.
    """

    def __init__(self):
        self.deterministic = deterministic_engine
        self.ioc = ioc_engine
        self.behavioral = behavioral_engine
        self.ml = ml_detector

    def evaluate_benchmark(self) -> Dict[str, Any]:
        """
        Runs the multi-layer detection engine against:
        1. All 10 synthetic attack scenarios (Malicious = True)
        2. Benign enterprise baseline telemetry (Malicious = False)
        
        Calculates:
        - True Positives (TP)
        - False Positives (FP)
        - True Negatives (TN)
        - False Negatives (FN)
        - Precision
        - Recall
        - F1 Score
        - False Positive Rate (FPR)
        - False Negative Rate (FNR)
        - PR-AUC
        """
        # Reset behavioral tracker states for clean benchmark isolation
        self.behavioral.reset()

        # Step 1: Normalize all attack events
        labeled_events: List[Tuple[SecurityEvent, bool, str]] = []  # (event, is_malicious, label)

        scenarios = get_synthetic_scenarios()
        for scenario in scenarios:
            for raw_ev in scenario["events"]:
                norm_ev = pipeline.normalize(raw_ev)
                labeled_events.append((norm_ev, True, scenario["id"]))

        # Step 2: Normalize all benign events
        for raw_benign in generate_benign_telemetry():
            norm_benign = pipeline.normalize(raw_benign)
            labeled_events.append((norm_benign, False, "benign_activity"))

        # Sort chronologically
        labeled_events.sort(key=lambda x: x[0].timestamp or datetime.min.replace(tzinfo=timezone.utc))

        tp = 0
        fp = 0
        tn = 0
        fn = 0

        eval_records = []
        confidences_and_labels = []  # List of (max_confidence, is_malicious)

        context_window: List[SecurityEvent] = []

        for event, is_malicious, label in labeled_events:
            alerts: List[Dict[str, Any]] = []

            # Run all 4 layers
            alerts.extend(self.deterministic.evaluate_event(event, context_window))
            alerts.extend(self.ioc.evaluate_event(event))
            alerts.extend(self.behavioral.evaluate_event(event, context_window))
            ml_alt = self.ml.generate_alert_if_anomaly(event, context_window)
            if ml_alt:
                alerts.append(ml_alt)

            detected = len(alerts) > 0
            max_conf = max([a.get("confidence", 80) for a in alerts]) if detected else 0
            confidences_and_labels.append((max_conf / 100.0, 1 if is_malicious else 0))

            if is_malicious:
                if detected:
                    tp += 1
                    outcome = "TP"
                else:
                    fn += 1
                    outcome = "FN"
            else:
                if detected:
                    fp += 1
                    outcome = "FP"
                else:
                    tn += 1
                    outcome = "TN"

            eval_records.append({
                "event_id": event.event_id,
                "event_type": event.event_type,
                "source": event.source,
                "is_malicious": is_malicious,
                "label": label,
                "detected": detected,
                "outcome": outcome,
                "alert_count": len(alerts),
                "rules_triggered": [a["detection_rule"] for a in alerts],
            })

            context_window.append(event)
            if len(context_window) > 100:
                context_window.pop(0)

        # Mathematical Metrics Computation
        total_samples = len(labeled_events)
        total_positives = tp + fn
        total_negatives = tn + fp

        precision = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
        recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
        f1 = float((2 * precision * recall) / (precision + recall)) if (precision + recall) > 0 else 0.0
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

        # PR-AUC Calculation across thresholds
        pr_auc = self._calculate_pr_auc(confidences_and_labels)

        return {
            "dataset_summary": {
                "total_events_evaluated": total_samples,
                "malicious_events": total_positives,
                "benign_events": total_negatives,
                "attack_scenarios_count": len(scenarios),
            },
            "confusion_matrix": {
                "true_positives": tp,
                "false_positives": fp,
                "true_negatives": tn,
                "false_negatives": fn,
            },
            "metrics": {
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1_score": round(f1, 4),
                "false_positive_rate": round(fpr, 4),
                "false_negative_rate": round(fnr, 4),
                "pr_auc": round(pr_auc, 4),
            },
            "evaluation_timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def _calculate_pr_auc(self, confidences_and_labels: List[Tuple[float, int]]) -> float:
        """Compute Area Under the Precision-Recall Curve using the trapezoidal rule."""
        if not confidences_and_labels:
            return 0.0

        thresholds = np.linspace(0.0, 1.0, num=21)
        precisions = []
        recalls = []

        total_pos = sum(label for _, label in confidences_and_labels)
        if total_pos == 0:
            return 0.0

        for thresh in thresholds:
            preds = [1 if conf >= thresh else 0 for conf, _ in confidences_and_labels]
            tp = sum(1 for p, (_, y) in zip(preds, confidences_and_labels) if p == 1 and y == 1)
            fp = sum(1 for p, (_, y) in zip(preds, confidences_and_labels) if p == 1 and y == 0)
            fn = sum(1 for p, (_, y) in zip(preds, confidences_and_labels) if p == 0 and y == 1)

            prec = (tp / (tp + fp)) if (tp + fp) > 0 else 1.0
            rec = (tp / (tp + fn)) if (tp + fn) > 0 else 0.0
            precisions.append(prec)
            recalls.append(rec)

        # Sort by recall ascending for integration
        sorted_pairs = sorted(zip(recalls, precisions), key=lambda x: x[0])
        r_sorted = [p[0] for p in sorted_pairs]
        p_sorted = [p[1] for p in sorted_pairs]

        # Trapezoidal area
        if hasattr(np, "trapezoid"):
            auc = float(np.trapezoid(p_sorted, r_sorted))
        else:
            auc = float(np.trapz(p_sorted, r_sorted))
        return float(np.clip(auc, 0.0, 1.0))


detection_evaluator = DetectionEvaluator()
