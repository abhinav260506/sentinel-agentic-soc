"""
Test Suite for Phase 7: Risk Engine, Policy Governance, Human Approval & Controlled Response.
Covers deterministic risk calculation, safety barriers, autonomy levels (0-3),
cryptographic single-use nonce tokens, anti-replay guards, mock adapters, rollback, and REST endpoints.
"""

import pytest
from app.services.risk_engine import risk_engine, FACTOR_WEIGHTS
from app.services.policy_engine import policy_engine
from app.services.response_service import response_service, generate_single_use_token
from app.response.mock_adapters import mock_adapters
from app.schemas.response import (
    RiskEvaluationRequest,
    PolicyEvaluationRequest,
    ResponseActionCreate,
    ResponseApprovalRequest,
)


@pytest.fixture(autouse=True)
def reset_response_environment():
    """Ensures mock adapters and policy engine are reset before each test."""
    mock_adapters.reset_state()
    policy_engine.set_autonomy_level("LEVEL_2_HUMAN_APPROVAL", "Test setup reset", "TEST_SUITE")
    yield
    mock_adapters.reset_state()
    policy_engine.set_autonomy_level("LEVEL_2_HUMAN_APPROVAL", "Test teardown reset", "TEST_SUITE")


# ---------------------------------------------------------------------------
# 1. Deterministic Risk Engine Unit Tests
# ---------------------------------------------------------------------------

def test_risk_engine_weights_sum_to_one():
    """Verifies that mathematical factor weights sum strictly to 1.00."""
    total = sum(FACTOR_WEIGHTS.values())
    assert abs(total - 1.00) < 0.0001, f"Weights must sum to 1.0, got {total}"


def test_risk_engine_deterministic_calculation():
    """Tests deterministic calculation without arbitrary LLM variance."""
    req = RiskEvaluationRequest(
        incident_id="INC-TEST-01",
        detection_confidence=0.95,
        behavioral_score=0.85,
        threat_intel_confidence=0.90,
        attack_stage="Credential Access",
        correlated_alerts_count=3,
        assets=["WKSTN-01.corp.internal"],
        users=["alice"],
    )
    res1 = risk_engine.calculate_risk(req)
    res2 = risk_engine.calculate_risk(req)

    assert res1.risk_score == res2.risk_score
    assert res1.severity == res2.severity
    assert res1.business_impact == res2.business_impact
    assert len(res1.contributing_factors) == 7


def test_risk_engine_asset_criticality_crown_jewel():
    """Tests that domain controllers and vaults trigger crown-jewel criticality."""
    score_wkstn = risk_engine.evaluate_asset_criticality(["WKSTN-01.corp.internal"])
    score_dc = risk_engine.evaluate_asset_criticality(["CORP-DC-01.corp.internal"])
    score_vault = risk_engine.evaluate_asset_criticality(["corp-keyvault-prod"])

    assert score_wkstn == 0.35
    assert score_dc == 1.00
    assert score_vault == 1.00


def test_risk_engine_user_privilege_levels():
    """Tests privilege scaling for administrators vs standard users."""
    score_standard = risk_engine.evaluate_user_privilege(["bob_contractor"])
    score_admin = risk_engine.evaluate_user_privilege(["globaladmin"])

    assert score_standard == 0.35
    assert score_admin == 1.00


def test_risk_engine_attack_stages_impact():
    """Tests that late-stage tactics (Impact/Exfiltration) generate higher risk than Reconnaissance."""
    req_recon = RiskEvaluationRequest(attack_stage="Reconnaissance", detection_confidence=0.90)
    req_impact = RiskEvaluationRequest(attack_stage="Impact", detection_confidence=0.90)

    res_recon = risk_engine.calculate_risk(req_recon)
    res_impact = risk_engine.calculate_risk(req_impact)

    assert res_impact.risk_score > res_recon.risk_score
    assert res_impact.severity in ["HIGH", "CRITICAL"]


# ---------------------------------------------------------------------------
# 2. Policy Engine Governance & Safety Shields Unit Tests
# ---------------------------------------------------------------------------

def test_policy_engine_shields_critical_os_process():
    """Safety Barrier: Terminating csrss.exe or lsass.exe must be strictly denied."""
    req = PolicyEvaluationRequest(action_type="TERMINATE_PROCESS", target="csrss.exe")
    res = policy_engine.evaluate_policy(req)

    assert res.is_permitted is False
    assert res.policy_verdict == "DENIED_BY_POLICY"
    assert "CRITICAL_SAFETY_VIOLATION" in res.reasons[0]


def test_policy_engine_shields_core_network_infrastructure():
    """Safety Barrier: Blocking loopback (127.0.0.1) or default gateway must be strictly denied."""
    for protected_ip in ["127.0.0.1", "10.0.0.1", "8.8.8.8"]:
        req = PolicyEvaluationRequest(action_type="BLOCK_IP", target=protected_ip)
        res = policy_engine.evaluate_policy(req)
        assert res.is_permitted is False
        assert res.policy_verdict == "DENIED_BY_POLICY"
        assert "CRITICAL_SAFETY_VIOLATION" in res.reasons[0]


def test_policy_engine_shields_breakglass_accounts():
    """Safety Barrier: Disabling emergency break-glass identities must be denied."""
    req = PolicyEvaluationRequest(action_type="DISABLE_USER", target="breakglass-admin")
    res = policy_engine.evaluate_policy(req)

    assert res.is_permitted is False
    assert res.policy_verdict == "DENIED_BY_POLICY"
    assert "CRITICAL_SAFETY_VIOLATION" in res.reasons[0]


def test_policy_engine_crown_jewel_requires_elevated_role():
    """Crown Jewel Protection: Isolating a Domain Controller requires SOC_MANAGER or ADMIN."""
    req = PolicyEvaluationRequest(action_type="ISOLATE_ENDPOINT", target="CORP-DC-01.corp.internal")
    res = policy_engine.evaluate_policy(req)

    assert res.is_permitted is True
    assert res.is_protected_target is True
    assert res.min_approver_role in ["SOC_MANAGER", "ADMIN"]
    assert res.requires_human_approval is True


def test_policy_autonomy_level_0_observe_blocks_all_actions():
    """Autonomy Level 0 (Observe): System is observation-only; response execution is blocked."""
    policy_engine.set_autonomy_level("LEVEL_0_OBSERVE", "Incident investigation freeze", "CISO")
    req = PolicyEvaluationRequest(action_type="ISOLATE_ENDPOINT", target="WKSTN-02.corp.internal")
    res = policy_engine.evaluate_policy(req)

    assert res.is_permitted is False
    assert res.policy_verdict == "ACTION_BLOCKED_AUTONOMY_LEVEL"


def test_policy_autonomy_level_3_high_impact_still_requires_human_approval():
    """Autonomy Level 3: Low-impact can auto-execute, but High-Impact STILL MANDATES human approval."""
    policy_engine.set_autonomy_level("LEVEL_3_CONTROLLED_AUTONOMOUS", "Elevated active threat", "SOC_MANAGER")

    # High-impact action
    high_req = PolicyEvaluationRequest(action_type="ISOLATE_ENDPOINT", target="WKSTN-02.corp.internal")
    high_res = policy_engine.evaluate_policy(high_req)
    assert high_res.requires_human_approval is True
    assert high_res.policy_verdict == "PERMITTED_WITH_APPROVAL"

    # Low-impact action
    low_req = PolicyEvaluationRequest(action_type="COLLECT_FORENSICS", target="WKSTN-02.corp.internal")
    low_res = policy_engine.evaluate_policy(low_req)
    assert low_res.requires_human_approval is False
    assert low_res.policy_verdict == "AUTO_EXECUTE_PERMITTED"


# ---------------------------------------------------------------------------
# 3. Cryptographic Token Anti-Replay & Human Approval Service Tests
# ---------------------------------------------------------------------------

def test_single_use_nonce_token_generation():
    """Verifies that approval tokens are nonced, uniquely signed, and tamper-resistant."""
    token1 = generate_single_use_token("ACT-001", "WKSTN-01", "ISOLATE_ENDPOINT")
    token2 = generate_single_use_token("ACT-001", "WKSTN-01", "ISOLATE_ENDPOINT")

    assert token1.startswith("APV-")
    assert token2.startswith("APV-")
    assert token1 != token2  # Unique nonce per generation


def test_response_action_lifecycle_and_anti_replay(db_session):
    """
    Tests complete lifecycle:
    Proposal -> Pending Approval with Nonce -> Approval & Execution -> Token Consumption & Replay Prevention.
    """
    # 1. Propose action
    create_req = ResponseActionCreate(
        incident_id="INC-2026-00101",
        action_type="ISOLATE_ENDPOINT",
        target="WKSTN-05.corp.internal",
        reason="Active malware beaconing detected.",
        risk_score=85.0,
    )
    action = response_service.create_action(db_session, create_req, creator="TEST_AGENT")
    assert action.status == "PENDING_APPROVAL"
    assert action.approval_token is not None
    saved_token = action.approval_token

    # 2. Approve action with valid token
    approval_req = ResponseApprovalRequest(decision="APPROVE", approval_token=saved_token)
    executed_action = response_service.handle_approval_decision(
        db_session,
        action.action_id,
        approval_req,
        user_id=1,
        username="analyst",
        user_role="SOC_ANALYST",
    )
    assert executed_action.status == "EXECUTED"
    assert executed_action.approval_token is None  # Token consumed
    assert "WKSTN-05.corp.internal" in mock_adapters.edr.isolated_hosts

    # 3. Anti-Replay test: Attempting to reuse the action / token must fail
    with pytest.raises(Exception) as exc_info:
        response_service.handle_approval_decision(
            db_session,
            action.action_id,
            approval_req,
            user_id=1,
            username="analyst",
            user_role="SOC_ANALYST",
        )
    assert "not PENDING_APPROVAL" in str(exc_info.value)


def test_forged_approval_token_is_rejected(db_session):
    """Adversarial Test: Submitting a forged approval token must be rejected."""
    create_req = ResponseActionCreate(
        incident_id="INC-2026-00101",
        action_type="BLOCK_IP",
        target="198.51.100.99",
        reason="Malicious C2 node.",
    )
    action = response_service.create_action(db_session, create_req)

    forged_req = ResponseApprovalRequest(decision="APPROVE", approval_token="APV-FORGED-00000000000000000000")
    with pytest.raises(Exception) as exc_info:
        response_service.handle_approval_decision(
            db_session,
            action.action_id,
            forged_req,
            user_id=1,
            username="attacker",
            user_role="SOC_ANALYST",
        )
    assert "forged approval token" in str(exc_info.value).lower()


def test_privilege_escalation_crown_jewel_blocked_for_analyst(db_session):
    """Adversarial Test: Junior analyst cannot approve isolation of Crown Jewel DC."""
    create_req = ResponseActionCreate(
        incident_id="INC-2026-00101",
        action_type="ISOLATE_ENDPOINT",
        target="CORP-DC-01.corp.internal",  # Crown Jewel
        reason="Containment",
    )
    action = response_service.create_action(db_session, create_req)

    approval_req = ResponseApprovalRequest(decision="APPROVE", approval_token=action.approval_token)
    with pytest.raises(Exception) as exc_info:
        response_service.handle_approval_decision(
            db_session,
            action.action_id,
            approval_req,
            user_id=2,
            username="junior_analyst",
            user_role="SOC_ANALYST",  # Lacks SOC_MANAGER role
        )
    assert "requires minimum role 'SOC_MANAGER'" in str(exc_info.value)


def test_compensating_rollback_workflow(db_session):
    """Tests executing and rolling back an EDR isolation action."""
    create_req = ResponseActionCreate(
        incident_id="INC-2026-00101",
        action_type="ISOLATE_ENDPOINT",
        target="WKSTN-09.corp.internal",
        reason="Ransomware containment.",
    )
    action = response_service.create_action(db_session, create_req)

    # Approve
    response_service.handle_approval_decision(
        db_session,
        action.action_id,
        ResponseApprovalRequest(decision="APPROVE", approval_token=action.approval_token),
        user_id=1,
        username="analyst",
    )
    assert "WKSTN-09.corp.internal" in mock_adapters.edr.isolated_hosts

    # Rollback
    rolled_back = response_service.rollback_action(db_session, action.action_id, user_id=1, username="analyst")
    assert rolled_back.status == "ROLLED_BACK"
    assert "WKSTN-09.corp.internal" not in mock_adapters.edr.isolated_hosts


# ---------------------------------------------------------------------------
# 4. REST API Endpoint Tests
# ---------------------------------------------------------------------------

def test_api_risk_evaluate(client, analyst_token):
    """Tests POST /api/v1/response/risk/evaluate endpoint."""
    payload = {
        "incident_id": "INC-2026-00101",
        "detection_confidence": 0.95,
        "behavioral_score": 0.85,
        "threat_intel_confidence": 0.90,
        "attack_stage": "Credential Access",
        "assets": ["WKSTN-01.corp.internal"],
        "users": ["alice"],
    }
    res = client.post("/api/v1/response/risk/evaluate", json=payload, headers={"Authorization": f"Bearer {analyst_token}"})
    assert res.status_code == 200
    data = res.json()
    assert "risk_score" in data
    assert data["severity"] in ["HIGH", "CRITICAL"]
    assert len(data["contributing_factors"]) == 7


def test_api_policy_evaluate(client, analyst_token):
    """Tests POST /api/v1/response/policy/evaluate endpoint."""
    payload = {"action_type": "TERMINATE_PROCESS", "target": "lsass.exe"}
    res = client.post("/api/v1/response/policy/evaluate", json=payload, headers={"Authorization": f"Bearer {analyst_token}"})
    assert res.status_code == 200
    data = res.json()
    assert data["is_permitted"] is False
    assert data["policy_verdict"] == "DENIED_BY_POLICY"


def test_api_autonomy_rbac_control(client, analyst_token, manager_token):
    """RBAC Test: Analyst cannot update autonomy level; Manager is permitted."""
    update_payload = {"autonomy_level": "LEVEL_3_CONTROLLED_AUTONOMOUS", "reason": "Major outbreak incident"}

    # Analyst attempt -> 403 Forbidden
    res_analyst = client.post("/api/v1/response/policy/autonomy", json=update_payload, headers={"Authorization": f"Bearer {analyst_token}"})
    assert res_analyst.status_code == 403

    # Manager attempt -> 200 OK
    res_mgr = client.post("/api/v1/response/policy/autonomy", json=update_payload, headers={"Authorization": f"Bearer {manager_token}"})
    assert res_mgr.status_code == 200
    assert "LEVEL_3_CONTROLLED_AUTONOMOUS" in res_mgr.json()["message"]


def test_api_propose_and_approve_action(client, analyst_token):
    """Tests end-to-end action proposal and approval via REST API."""
    propose_payload = {
        "incident_id": "INC-2026-00101",
        "action_type": "BLOCK_IP",
        "target": "198.51.100.200",
        "reason": "ThreatFox verified Cobalt Strike beacon",
        "risk_score": 88.0,
    }
    res_prop = client.post("/api/v1/response/actions", json=propose_payload, headers={"Authorization": f"Bearer {analyst_token}"})
    assert res_prop.status_code == 201
    action = res_prop.json()
    action_id = action["action_id"]
    token = action["approval_token"]
    assert action["status"] == "PENDING_APPROVAL"

    # Fetch pending
    res_pending = client.get("/api/v1/response/actions/pending", headers={"Authorization": f"Bearer {analyst_token}"})
    assert res_pending.status_code == 200
    assert any(a["action_id"] == action_id for a in res_pending.json())

    # Approve
    decision_payload = {"decision": "APPROVE", "approval_token": token, "approval_notes": "Verified C2 beacon traffic."}
    res_app = client.post(f"/api/v1/response/actions/{action_id}/decision", json=decision_payload, headers={"Authorization": f"Bearer {analyst_token}"})
    assert res_app.status_code == 200
    assert res_app.json()["status"] == "EXECUTED"

    # Verify Mock Adapters state reflects IP block
    res_state = client.get("/api/v1/response/adapters/live-state", headers={"Authorization": f"Bearer {analyst_token}"})
    assert res_state.status_code == 200
    assert "198.51.100.200" in res_state.json()["blocked_ips"]
