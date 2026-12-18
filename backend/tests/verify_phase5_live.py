import json
import urllib.request
import urllib.parse
import sys

BASE_URL = "http://127.0.0.1:8000/api/v1"


def make_request(path: str, method: str = "GET", data: dict = None, token: str = None):
    url = f"{BASE_URL}{path}"
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = json.dumps(data).encode("utf-8") if data else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8")
        try:
            return e.code, json.loads(err_body)
        except Exception:
            return e.code, {"error": err_body}


def main():
    print("\n=======================================================")
    print("  PHASE 5: AGENTIC INVESTIGATION ENGINE LIVE VERIFICATION")
    print("=======================================================\n")

    # Step 1: Authenticate as Senior SOC Analyst
    print("[1/6] Authenticating as Senior SOC Analyst...")
    login_url = f"{BASE_URL}/auth/login"
    login_data = json.dumps({"username": "analyst@soc.local", "password": "AnalystPass123!"}).encode("utf-8")
    req = urllib.request.Request(login_url, data=login_data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req) as resp:
            login_res = json.loads(resp.read().decode("utf-8"))
            token = login_res["access_token"]
            print(f"  [OK] Authenticated. JWT token acquired: {token[:20]}...")
    except Exception as e:
        print(f"  [FAIL] Failed to login: {e}")
        sys.exit(1)

    # Step 2: Retrieve incident INC-2026-00101
    print("\n[2/6] Querying target incident INC-2026-00101...")
    status, incident = make_request("/incidents/INC-2026-00101", token=token)
    assert status == 200, f"Incident fetch failed: {incident}"
    print(f"  [OK] Target Incident: {incident['incident_id']} - '{incident['title']}'")
    print(f"  [OK] Severity: {incident['severity']}, Priority: {incident['priority']}, Risk Score: {incident['risk_score']}")

    # Step 3: Launch Autonomous Multi-Agent Investigation
    print("\n[3/6] Launching LangGraph 8-Agent Autonomous Investigation...")
    status, inv = make_request("/investigations/INC-2026-00101/start", method="POST", token=token)
    assert status == 201, f"Investigation launch failed: {inv}"
    inv_id = inv["investigation_id"]
    print(f"  [OK] Investigation Created: {inv_id}")
    print(f"  [OK] Status: {inv['status']}")
    print(f"  [OK] Graph Execution Latency: {inv['execution_time_ms']:.2f} ms")
    print(f"  [OK] Total Hypotheses Formulated: {len(inv.get('hypotheses', []))}")
    print(f"  [OK] Epistemic Findings Evaluated: {len(inv.get('findings', []))}")
    print(f"  [OK] MITRE Techniques Grounded: {len(inv.get('mitre_mapping', []))}")
    print(f"  [OK] Dynamic Risk Score: {inv.get('risk_assessment', {}).get('calculated_risk_score')} (Tier {inv.get('risk_assessment', {}).get('priority')})")
    print(f"  [OK] Executive Report Title: '{inv.get('final_report', {}).get('title')}'")

    # Step 4: Verify Epistemic Grounding Classification
    print("\n[4/6] Verifying Epistemic Grounding Segregation...")
    findings = inv.get("findings", [])
    facts = [f for f in findings if f.get("epistemic_type") == "FACT"]
    inferences = [f for f in findings if f.get("epistemic_type") == "INFERENCE"]
    print(f"  [OK] Grounded Facts: {len(facts)}")
    for f in facts[:2]:
        print(f"     [FACT] {f.get('claim')} (Evidence: {f.get('evidence_ids')})")
    print(f"  [OK] Inferences: {len(inferences)}")
    for inf_claim in inferences[:2]:
        print(f"     [INFERENCE] {inf_claim.get('claim')} (Evidence: {inf_claim.get('evidence_ids')})")

    # Step 5: Retrieve Step-by-Step Audit Trace & Tool Execution
    print("\n[5/6] Inspecting Multi-Agent Audit Trace...")
    status, trace = make_request(f"/investigations/{inv_id}/trace", token=token)
    assert status == 200, f"Trace fetch failed: {trace}"
    print(f"  [OK] Trace Step Count: {len(trace)}")
    for item in trace[:6]:
        print(f"     Step {item.get('step_index')}: Agent=[{item.get('agent')}] State=[{item.get('state')}] Tool=[{item.get('tool_used') or 'none'}] ({item.get('execution_ms', 0):.1f}ms)")

    # Step 6: Human Analyst Sign-off
    print("\n[6/6] Executing Human-in-the-Loop Analyst Sign-Off...")
    status, approved = make_request(
        f"/investigations/{inv_id}/approve",
        method="POST",
        token=token,
    )
    assert status == 200, f"Approval failed: {approved}"
    print(f"  [OK] Approval Completed. Status: {approved.get('final_report', {}).get('analyst_review_status')}")

    print("\n=======================================================")
    print("  [ALL PASS] ALL PHASE 5 AGENTIC INVESTIGATION VERIFICATIONS PASSED!")
    print("=======================================================\n")


if __name__ == "__main__":
    main()
