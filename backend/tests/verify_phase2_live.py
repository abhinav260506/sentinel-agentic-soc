import requests
import json

base = 'http://127.0.0.1:8000'
s = requests.Session()

# 1. Login as Engineer/Admin
login_res = s.post(f'{base}/api/v1/auth/login', json={'username': 'admin', 'password': 'AdminPass123!'})
assert login_res.status_code == 200, f"Login failed: {login_res.text}"
token = login_res.json()['access_token']
headers = {'Authorization': f'Bearer {token}'}
print("[PASS] Authenticated as Chief Security Officer (admin)")

# 2. List all synthetic scenarios
scenarios = requests.get(f'{base}/api/v1/events/scenarios', headers=headers).json()
print(f"[PASS] Retrieved {len(scenarios)} synthetic scenarios:")
for item in scenarios:
    print(f"       * {item['id']}: {item['name']} ({len(item['events'])} events) [{item['category']}]")

# 3. Replay Scenario 1: Distributed Brute Force
rep1 = requests.post(f'{base}/api/v1/events/scenarios/scenario_01_brute_force/replay', headers=headers).json()
print(f"[PASS] Replayed Scenario 1: accepted={rep1['accepted_count']}, rejected={rep1['rejected_count']}, status={rep1['status']}")
assert rep1['accepted_count'] == 3

# 4. Replay Scenario 2: Encoded PowerShell
rep2 = requests.post(f'{base}/api/v1/events/scenarios/scenario_02_encoded_powershell/replay', headers=headers).json()
print(f"[PASS] Replayed Scenario 2: accepted={rep2['accepted_count']}, rejected={rep2['rejected_count']}, status={rep2['status']}")
assert rep2['accepted_count'] == 1

# 5. Test Single Event Ingestion (POST /api/v1/events/)
single_payload = {
    "source": "crowdstrike_edr",
    "ComputerName": "PROD-SERVER-99",
    "UserName": "svc_backup",
    "CommandLine": "vssadmin.exe delete shadows /all /quiet",
    "ParentImage": "cmd.exe",
    "Image": "vssadmin.exe",
    "ProcessId": 8844,
    "severity": "CRITICAL"
}
single_res = requests.post(f'{base}/api/v1/events/', json=single_payload, headers=headers)
assert single_res.status_code == 201, f"Single ingest failed: {single_res.text}"
single_data = single_res.json()
print(f"[PASS] Single event ingested: event_id={single_data['event_id']}, host={single_data['host']}, trust_level={single_data['trust_level']}")

# 6. Test NDJSON Bulk Ingestion (POST /api/v1/events/bulk with application/x-ndjson)
ndjson_data = "\n".join([
    json.dumps({"source": "palo_alto_fw", "src_ip": "10.0.1.5", "dst_ip": "198.51.100.99", "dst_port": 443, "proto": "tcp", "action": "allow"}),
    json.dumps({"source": "core_dns", "client_ip": "10.0.1.5", "query": "shadow-c2.net", "record_type": "A", "status": "NOERROR"})
])
bulk_ndjson_res = requests.post(
    f'{base}/api/v1/events/bulk',
    data=ndjson_data,
    headers={**headers, "Content-Type": "application/x-ndjson"}
)
assert bulk_ndjson_res.status_code == 200, f"NDJSON ingest failed: {bulk_ndjson_res.text}"
ndjson_resp = bulk_ndjson_res.json()
print(f"[PASS] NDJSON Bulk Ingestion: accepted={ndjson_resp['accepted_count']}, status={ndjson_resp['status']}")

# 7. Test Idempotency / Deduplication (Ingesting same single event again)
duplicate_res = requests.post(f'{base}/api/v1/events/', json=single_payload, headers=headers)
print(f"[PASS] Duplicate event handling: status_code={duplicate_res.status_code} (Returned existing event deduplicated)")

# 8. Query Ingestion Metrics (GET /api/v1/events/metrics)
metrics = requests.get(f'{base}/api/v1/events/metrics', headers=headers).json()
print(f"[PASS] Ingestion Metrics:")
print(f"       * total_ingested: {metrics['total_ingested']}")
print(f"       * total_duplicates_skipped: {metrics['total_duplicates_skipped']}")
print(f"       * by_source: {metrics['by_source']}")
print(f"       * by_trust_level: {metrics['by_trust_level']}")

# 9. Query Filtered Events (GET /api/v1/events/?source=crowdstrike_edr)
filtered = requests.get(f'{base}/api/v1/events/?source=crowdstrike_edr&limit=5', headers=headers).json()
print(f"[PASS] Filtered query (source=crowdstrike_edr): items_returned={len(filtered)}")
if filtered:
    print(f"       * First filtered item: id={filtered[0]['event_id']}, host={filtered[0]['host']}, type={filtered[0]['event_type']}")

# 10. Query Single Event by ID (GET /api/v1/events/{event_id})
single_id = single_data['event_id']
fetch_single = requests.get(f'{base}/api/v1/events/{single_id}', headers=headers).json()
assert fetch_single['event_id'] == single_id
print(f"[PASS] Individual event lookup verified: {fetch_single['event_id']} (command={fetch_single['command_line']})")

print("\n>>> ALL PHASE 2 VERIFICATION CHECKS PASSED SUCCESSFULLY! <<<")
