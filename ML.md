# AEGIS — Machine Learning Model Specifications

## 1. Overview & Principles

In accordance with AEGIS architectural principles:
- **ML is never treated as an infallible oracle.**
- Models are evaluated on ground-truth datasets with published confusion matrices.
- Models produce calibrated anomaly scores and confidence intervals, which are combined with deterministic rules and graph correlation.

---

## 2. Model 1: Isolation Forest Anomaly Detector

### Model Metadata
- **Class**: `IsolationForestAnomalyDetector`
- **Algorithm**: Scikit-Learn Isolation Forest (Ensemble of 100 Isolation Trees)
- **Model Version**: `v1.0.0`
- **Contamination Parameter**: `0.08`
- **Evaluation Mode**: Offline / Local Deterministic Inference

### Feature Vector (7 Dimensions)
| Feature Name | Type | Range | Description |
| :--- | :---: | :---: | :--- |
| `event_frequency` | Float | $[0, 50]$ | Number of events observed in context window |
| `failed_auth_ratio` | Float | $[0.0, 1.0]$ | Fraction of events representing logon failures |
| `unique_dest_ports` | Float | $[1, \infty)$ | Number of distinct destination ports contacted |
| `off_hours_flag` | Binary | $\{0, 1\}$ | Flag indicating activity between 19:00 and 07:00 local time |
| `command_entropy` | Float | $[0.0, 8.0]$ | Shannon entropy of process command line |
| `external_ip_flag` | Binary | $\{0, 1\}$ | Flag indicating public non-RFC 1918 destination IP |
| `high_severity_ratio`| Float | $[0.0, 1.0]$ | Density of high/critical upstream event flags |

### Output Contract
```json
{
  "anomaly_score": 0.8245,
  "raw_decision_score": -0.2163,
  "prediction": -1,
  "is_anomaly": true,
  "confidence": 88,
  "model_name": "IsolationForestAnomalyDetector",
  "model_version": "v1.0.0"
}
```

---

## 3. Model 2: Supervised Threat Classifier

### Model Metadata
- **Class**: `SupervisedThreatClassifier`
- **Algorithm**: Random Forest Classifier (100 Trees, Max Depth = 5)
- **Model Version**: `v1.0.0`
- **Training Set**: Ground-truth labeled attack telemetry scenarios (label = 1) paired with clean enterprise baseline events (label = 0).

### Output Contract
```json
{
  "prediction": 1,
  "is_threat": true,
  "threat_probability": 0.9421,
  "confidence": 94,
  "model_name": "SupervisedThreatClassifier",
  "model_version": "v1.0.0",
  "features_used": {
    "event_frequency": 14.0,
    "failed_auth_ratio": 0.65,
    "unique_dest_ports": 5.0,
    "off_hours_flag": 1.0,
    "command_entropy": 5.2,
    "external_ip_flag": 1.0,
    "high_severity_ratio": 0.8
  }
}
```

---

## 4. Model Governance & Reproducibility
- Random seeds are pinned (`random_state=42`) across all estimators to ensure 100% mathematical reproducibility.
- All decisions record `model_name` and `model_version` in the database to enable historical auditability.
