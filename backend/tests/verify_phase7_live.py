"""
Live End-to-End Verification Script for Phase 7:
Risk Engine, Policy Engine, Human Approval & Controlled Response.
Runs against live FastAPI server at http://127.0.0.1:8000
"""

import urllib.request
import json
import sys

BASE_URL = "http://127.0.0.1:8000/api/v1"


def make_request(endpoint: str, method: str = "GET", data: dict = None, token: str = None):
    url = f"{BASE_URL}{endpoint}"
    payload = json.dumps(data).encode("utf-8") if data else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, data=payload, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8")
        try:
            return e.code, json.loads(body)
        except Exception:
            return e.code, body


def main():
    print("=" * 70)
    print("  PHASE 7: RISK ENGINE, POLICY GOVERNANCE & CONTROLLED RESPONSE VERIFICATION")
    print("=" * 70)

    # 1. Authenticate Analyst & Manager
    print("\n[Step 1] Authenticating SOC Analyst and SOC Manager personas...")
    code, auth_res = make_request("/auth/login", "POST", {"username": "analyst", "password": "AnalystPass123!"})
    assert code == 200, f"Analyst login failed: {auth_res}"
    analyst_token = auth_res["access_token"]
    print("  [OK] Authenticated Senior SOC Analyst.")

    code, mgr_res = make_request("/auth/login", "POST", {"username": "manager", "password": "ManagerPass123!"})
    assert code == 200, f"Manager login failed: {mgr_res}"
    mgr_token = mgr_res["access_token"]
    print("  [OK] Authenticated SOC Operations Manager.")

    # 2. Inspect and Modify Autonomy Level
    print("\n[Step 2] Validating Autonomy Level Governance & RBAC Control...")
    code, autonomy_data = make_request("/response/policy/autonomy", "GET", token=analyst_token)
    assert code == 200, f"Get autonomy failed: {autonomy_data}"
    print(f"  [OK] Active Autonomy Level: {autonomy_data['current_autonomy_level']}")
    print(f"      Supported Levels: {', '.join(autonomy_data['supported_levels'])}")

    # Junior analyst attempt to set autonomy -> 403
    code, err_res = make_request("/response/policy/autonomy", "POST", {"autonomy_level": "LEVEL_3_CONTROLLED_AUTONOMOUS", "reason": "unauthorized"}, token=analyst_token)
    assert code == 403, "Analyst should be denied from changing autonomy!"
    print("  [OK] RBAC Verified: Analyst denied from altering autonomy level (HTTP 403).")

    # Manager setting autonomy -> 200
    code, update_res = make_request("/response/policy/autonomy", "POST", {"autonomy_level": "LEVEL_2_HUMAN_APPROVAL", "reason": "Enforcing Zero-Trust Human in Loop"}, token=mgr_token)
    assert code == 200
    print("  [OK] RBAC Verified: SOC Manager authorized to set autonomy level (HTTP 200).")

    # 3. Deterministic Risk Engine Multi-Factor Calculation
    print("\n[Step 3] Deterministic Multi-Factor Risk Engine Evaluation...")
    risk_req = {
        "incident_id": "INC-2026-00101",
        "detection_confidence": 0.95,
        "behavioral_score": 0.88,
        "threat_intel_confidence": 0.90,
        "attack_stage": "Credential Access",
        "correlated_alerts_count": 4,
        "assets": ["WKSTN-01.corp.internal"],
        "users": ["alice"],
    }
    code, risk_res = make_request("/response/risk/evaluate", "POST", risk_req, token=analyst_token)
    assert code == 200, f"Risk evaluation failed: {risk_res}"
    print(f"  [OK] Deterministic Quantitative Score: {risk_res['risk_score']}/100")
    print(f"      Severity Tier: {risk_res['severity']} | Business Impact: {risk_res['business_impact']}")
    print(f"      Calculated Confidence: {risk_res['confidence']*100:.1f}%")
    print("      Contributing Mathematical Factors:")
    for factor in risk_res["contributing_factors"]:
        print(f"        - {factor['factor_name']:<24}: Raw={factor['raw_value']:<4} Weight={factor['weight']:<4} -> Weighted Score={factor['weighted_score']:<5} pts ({factor['description']})")

    # 4. Policy Engine Safety Barriers & Protected Shields
    print("\n[Step 4] Testing Policy Engine Safety Barriers & Shields...")
    # Shield 1: Critical OS Process Termination
    code, os_check = make_request("/response/policy/evaluate", "POST", {"action_type": "TERMINATE_PROCESS", "target": "lsass.exe"}, token=analyst_token)
    assert code == 200 and os_check["is_permitted"] is False
    print(f"  [OK] Kernel OS Shield: TERMINATE_PROCESS lsass.exe -> {os_check['policy_verdict']} (DENIED)")

    # Shield 2: Core Network IP Loopback Drop
    code, ip_check = make_request("/response/policy/evaluate", "POST", {"action_type": "BLOCK_IP", "target": "127.0.0.1"}, token=analyst_token)
    assert code == 200 and ip_check["is_permitted"] is False
    print(f"  [OK] Core Network Shield: BLOCK_IP 127.0.0.1 -> {ip_check['policy_verdict']} (DENIED)")

    # Shield 3: Crown Jewel Host Dual-Custody Check
    code, cj_check = make_request("/response/policy/evaluate", "POST", {"action_type": "ISOLATE_ENDPOINT", "target": "CORP-DC-01.corp.internal"}, token=analyst_token)
    assert code == 200 and cj_check["min_approver_role"] in ["SOC_MANAGER", "ADMIN"]
    print(f"  [OK] Crown Jewel Shield: ISOLATE_ENDPOINT Domain Controller -> Requires {cj_check['min_approver_role']}")

    # 5. Propose Response Action & Nonce Generation
    print("\n[Step 5] Proposing Response Action & Nonce Token Generation...")
    propose_payload = {
        "incident_id": "INC-2026-00101",
        "action_type": "ISOLATE_ENDPOINT",
        "target": "WKSTN-01.corp.internal",
        "reason": "Contain active Cobalt Strike beaconing and credential dumping.",
        "risk_score": risk_res["risk_score"],
        "reversibility": "EASILY_REVERSIBLE",
    }
    code, action = make_request("/response/actions", "POST", propose_payload, token=analyst_token)
    assert code == 201, f"Propose failed: {action}"
    action_id = action["action_id"]
    approval_token = action["approval_token"]
    print(f"  [OK] Action Created: {action_id} targeting {action['target']}")
    print(f"      Status: {action['status']} | Requires Approval: {action['requires_approval']}")
    print(f"      Cryptographic Nonce Token: {approval_token}")

    # 6. Adversarial Test: Forged Approval Token
    print("\n[Step 6] Adversarial Verification: Forged Approval Token Rejection...")
    forged_decision = {"decision": "APPROVE", "approval_token": "APV-FORGED-00000000000000000000"}
    code, forge_err = make_request(f"/response/actions/{action_id}/decision", "POST", forged_decision, token=analyst_token)
    assert code == 403, f"Expected 403 Forbidden for forged token, got {code}"
    print("  [OK] Forgery Blocked: Tampered approval token strictly rejected (HTTP 403 Forbidden).")

    # 7. Valid Human Approval & Mock EDR Execution
    print("\n[Step 7] Human Analyst Approval & Mock Adapter Execution...")
    valid_decision = {
        "decision": "APPROVE",
        "approval_token": approval_token,
        "approval_notes": "Triage verified malicious Cobalt Strike C2 network beacon.",
    }
    code, approved_act = make_request(f"/response/actions/{action_id}/decision", "POST", valid_decision, token=analyst_token)
    assert code == 200, f"Approval failed: {approved_act}"
    assert approved_act["status"] == "EXECUTED"
    print(f"  [OK] Action Status: {approved_act['status']} (Executed via MockEDRAdapter)")
    print(f"      Execution Receipt: {approved_act['execution_receipt']['output_summary']}")
    print(f"      Simulated Latency: {approved_act['execution_receipt']['latency_ms']}ms")

    # 8. Anti-Replay Guard: Consumed Token Invalidation
    print("\n[Step 8] Anti-Replay Verification: Reusing Consumed Token...")
    code, replay_err = make_request(f"/response/actions/{action_id}/decision", "POST", valid_decision, token=analyst_token)
    assert code == 400, f"Expected 400 Bad Request on replay, got {code}"
    print("  [OK] Anti-Replay Verified: Action already in EXECUTED state; single-use token invalidated.")

    # 9. Verify Live Mock Adapters Telemetry State
    print("\n[Step 9] Inspecting Mock Adapters Live Containment State...")
    code, adapters_state = make_request("/response/adapters/live-state", "GET", token=analyst_token)
    assert code == 200
    assert "WKSTN-01.corp.internal" in adapters_state["isolated_endpoints"]
    print(f"  [OK] Active Isolated Endpoints: {adapters_state['isolated_endpoints']}")
    print(f"      Active Blocked IPs: {adapters_state['blocked_ips']}")
    print(f"      Active Disabled Users: {adapters_state['disabled_users']}")

    # 10. Compensating Rollback Execution
    print("\n[Step 10] Executing Compensating Rollback...")
    code, rolled_back_act = make_request(f"/response/actions/{action_id}/rollback", "POST", token=analyst_token)
    assert code == 200, f"Rollback failed: {rolled_back_act}"
    assert rolled_back_act["status"] == "ROLLED_BACK"
    print(f"  [OK] Action Status: {rolled_back_act['status']}")

    code, updated_state = make_request("/response/adapters/live-state", "GET", token=analyst_token)
    assert "WKSTN-01.corp.internal" not in updated_state["isolated_endpoints"]
    print("  [OK] Endpoint connectivity restored in Mock EDR Adapter state.")

    print("\n" + "=" * 70)
    print("  ALL PHASE 7 RISK, POLICY, APPROVAL & RESPONSE CHECKS PASSED [OK]!")
    print("=" * 70)


if __name__ == "__main__":
    main()
