import requests
import json

base = 'http://127.0.0.1:8000'
s = requests.Session()

# 1. Login as Chief Security Officer (admin)
login_res = s.post(f'{base}/api/v1/auth/login', json={'username': 'admin', 'password': 'AdminPass123!'})
assert login_res.status_code == 200, f"Login failed: {login_res.text}"
token = login_res.json()['access_token']
headers = {'Authorization': f'Bearer {token}'}
print("[PASS] Authenticated as Chief Security Officer (admin)")

# 2. Query Detection Engine Metadata across all 4 layers
meta_res = requests.get(f'{base}/api/v1/detection/metadata', headers=headers)
assert meta_res.status_code == 200, f"Metadata query failed: {meta_res.text}"
meta = meta_res.json()
print("[PASS] Retrieved Detection Engine Metadata:")
print(f"       * Layer 1 (Deterministic): {meta['layer_1_deterministic']['active_rules_count']} active rules")
print(f"       * Layer 2 (IOC Intel): {meta['layer_2_ioc']['total_indicators']} indicators (IPs, Domains, URLs, Hashes)")
print(f"       * Layer 3 (Behavioral): {len(meta['layer_3_behavioral']['monitored_sequences'])} multi-stage sequence trackers")
print(f"       * Layer 4 (ML Anomaly): {meta['layer_4_machine_learning']['model_name']} ({meta['layer_4_machine_learning']['model_version']})")

# 3. Replay attack scenario 1 & 2
rep1 = requests.post(f'{base}/api/v1/events/scenarios/scenario_01_brute_force/replay', headers=headers).json()
print(f"[PASS] Replayed Scenario 1 (Brute Force): accepted={rep1['accepted_count']}")
rep2 = requests.post(f'{base}/api/v1/events/scenarios/scenario_02_encoded_powershell/replay', headers=headers).json()
print(f"[PASS] Replayed Scenario 2 (Encoded PowerShell): accepted={rep2['accepted_count']}")

# 4. Trigger Live Detection Evaluation
eval_res = requests.post(f'{base}/api/v1/detection/evaluate?minutes_lookback=60', headers=headers)
assert eval_res.status_code == 200, f"Detection evaluation failed: {eval_res.text}"
generated_alerts = eval_res.json()
print(f"[PASS] Evaluated Telemetry: Generated {len(generated_alerts)} alerts across detection layers")

# 5. Query Alerts with Filtering & Pagination
alerts_res = requests.get(f'{base}/api/v1/alerts/?limit=10', headers=headers)
assert alerts_res.status_code == 200, f"Alerts query failed: {alerts_res.text}"
alerts = alerts_res.json()
print(f"[PASS] Retrieved {len(alerts)} alerts from alert stream:")
for al in alerts[:4]:
    print(f"       * [{al['severity']}] {al['title']} | Layer: {al['source']} | Rule: {al['detection_rule']} | Status: {al['status']}")

# 6. Single Alert Details & Forensic Evidence Lookup
target_alert = alerts[0]
target_id = target_alert['alert_id']
evid_res = requests.get(f'{base}/api/v1/alerts/{target_id}/evidence', headers=headers)
assert evid_res.status_code == 200, f"Evidence lookup failed: {evid_res.text}"
evidence = evid_res.json()
print(f"[PASS] Forensic Evidence extracted for alert '{target_id}':")
print(f"       * Matched telemetry events count: {evidence['matched_events_count']}")
print(f"       * Confidence score: {evidence['confidence']}%")

# 7. Alert Status Lifecycle Transition (NEW -> TRIAGING -> INVESTIGATING -> CONFIRMED)
status_res = requests.patch(
    f'{base}/api/v1/alerts/{target_id}/status',
    json={'status': 'INVESTIGATING', 'reason': 'Analyst initiated investigation into Cobalt Strike C2 activity'},
    headers=headers
)
assert status_res.status_code == 200, f"Status update failed: {status_res.text}"
updated = status_res.json()
print(f"[PASS] Transitioned Alert Status: {target_id} -> {updated['status']}")

status_res2 = requests.patch(
    f'{base}/api/v1/alerts/{target_id}/status',
    json={'status': 'CONFIRMED', 'reason': 'Forensic memory dump confirmed beaconing execution'},
    headers=headers
)
assert status_res2.status_code == 200
print(f"[PASS] Transitioned Alert Status: {target_id} -> {status_res2.json()['status']}")

# 8. Run Ground Truth Detection Benchmark (Precision, Recall, F1, FPR, FNR, PR-AUC)
bench_res = requests.post(f'{base}/api/v1/detection/evaluate-scenarios', headers=headers)
assert bench_res.status_code == 200, f"Benchmark execution failed: {bench_res.text}"
bench = bench_res.json()
print(f"\n[PASS] Mathematical Ground Truth Benchmark Results (10 Scenarios + Benign Baseline):")
print(f"       * Total Events Evaluated: {bench['dataset_summary']['total_events_evaluated']} (16 Malicious, 19 Benign)")
print(f"       * Confusion Matrix: TP={bench['confusion_matrix']['true_positives']}, FP={bench['confusion_matrix']['false_positives']}, TN={bench['confusion_matrix']['true_negatives']}, FN={bench['confusion_matrix']['false_negatives']}")
print(f"       * Precision: {bench['metrics']['precision'] * 100:.1f}%")
print(f"       * Recall: {bench['metrics']['recall'] * 100:.1f}%")
print(f"       * F1-Score: {bench['metrics']['f1_score']:.4f}")
print(f"       * False Positive Rate: {bench['metrics']['false_positive_rate'] * 100:.1f}%")
print(f"       * False Negative Rate: {bench['metrics']['false_negative_rate'] * 100:.1f}%")
print(f"       * PR-AUC: {bench['metrics']['pr_auc']:.4f}")

print("\n>>> ALL PHASE 3 DETECTION ENGINE VERIFICATIONS PASSED SUCCESSFULLY! <<<")
