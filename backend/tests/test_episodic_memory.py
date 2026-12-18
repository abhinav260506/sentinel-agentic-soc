import pytest
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from fastapi.testclient import TestClient

from app.main import app
from app.db.session import SessionLocal
from app.models.user import User
from app.models.incident import Incident
from app.rag.episodic_memory import episodic_memory
from app.services.feedback_service import feedback_service
from app.agents.specialized.investigation import investigation_agent
from app.core.security import create_access_token


@pytest.fixture
def db(db_session: Session):
    return db_session


@pytest.fixture
def auth_headers(db: Session):
    user = db.query(User).filter(User.username == "analyst").first()
    token = create_access_token(subject=str(user.id), roles=[r.name for r in user.roles])
    return {"Authorization": f"Bearer {token}"}


def test_episodic_memory_indexing_and_query(db: Session):
    """Test indexing a resolved incident and querying it by semantic similarity."""
    doc = episodic_memory.index_resolved_incident(
        db=db,
        incident_id="INC-TEST-9999",
        title="Zero-Day Confluence OGNL Remote Code Execution",
        summary="Attacker exploited CVE-2022-26134 in Atlassian Confluence server to execute bash commands.",
        root_cause="Unauthenticated OGNL expression injection in Confluence web server.",
        mitre_techniques=["T1190", "T1059.004"],
        successful_mitigation="Playbook-12 (Emergency WAF Rule & Immediate Confluence Patching)",
        analyst_notes="Attacker dropped webshell at /confluence/shell.jsp",
        affected_assets=["wiki-prod-01.corp.internal"],
        severity="CRITICAL",
    )
    assert doc is not None
    assert doc.collection == "historical_incident"

    # Query with semantic variant
    matches = episodic_memory.query_similar_incidents(
        db=db,
        query={"title": "Confluence OGNL Injection Exploit", "techniques": ["T1190"]},
        top_k=3,
        min_similarity=0.50,
    )
    assert len(matches) > 0
    top = matches[0]
    assert top["incident_id"] == "INC-TEST-9999"
    assert top["similarity"] >= 0.60
    assert "Playbook-12" in top["successful_mitigation"]


def test_episodic_memory_precedent_formatting(db: Session):
    """Test precedent briefing text generation for agent prompts."""
    matches = episodic_memory.query_similar_incidents(
        db=db,
        query="Jenkins automation server RCE vulnerability",
        top_k=1,
        min_similarity=0.40,
    )
    assert len(matches) > 0
    briefing = episodic_memory.format_precedent_briefing(matches)
    assert "INSTITUTIONAL SOC MEMORY PRECEDENT:" in briefing
    assert "INC-2025-0042" in briefing or matches[0]["incident_id"] in briefing
    assert "Proven Resolution:" in briefing


def test_continuous_feedback_penalty_and_reward(db: Session):
    """Test dynamic confidence tuning based on analyst False/True Positive verdicts."""
    rule_id = "RULE-TEST-EVAL"
    base_conf = 0.90

    # Initial confidence without feedback equals base
    initial = feedback_service.get_tuned_confidence(db, rule_id, base_conf)
    assert initial == base_conf

    # Record False Positive feedback -> penalty
    fb1 = feedback_service.record_feedback(
        db=db,
        target_type="ALERT",
        target_id="alt-eval-01",
        feedback_type="FALSE_POSITIVE",
        original_value="NEW",
        adjusted_value="FALSE_POSITIVE",
        rule_id=rule_id,
        notes="Legitimate automated vulnerability scan",
        analyst_username="analyst",
    )
    assert fb1.confidence_delta == -feedback_service.FP_PENALTY_STEP

    tuned_after_fp = feedback_service.get_tuned_confidence(db, rule_id, base_conf)
    assert tuned_after_fp < base_conf
    assert tuned_after_fp == round(base_conf - feedback_service.FP_PENALTY_STEP, 3)

    # Record True Positive feedback -> reward
    fb2 = feedback_service.record_feedback(
        db=db,
        target_type="ALERT",
        target_id="alt-eval-02",
        feedback_type="TRUE_POSITIVE",
        original_value="NEW",
        adjusted_value="TRUE_POSITIVE",
        rule_id=rule_id,
        notes="Confirmed malicious exploitation attempt",
        analyst_username="analyst",
    )
    assert fb2.confidence_delta == feedback_service.TP_REWARD_STEP

    tuned_after_tp = feedback_service.get_tuned_confidence(db, rule_id, base_conf)
    assert tuned_after_tp == round(tuned_after_fp + feedback_service.TP_REWARD_STEP, 3)


def test_investigation_agent_episodic_enrichment():
    """Test that Stage 1 Investigation Agent queries episodic memory and enriches state."""
    state = {
        "incident_id": 101,
        "incident_uid": "INC-2026-00101",
        "incident_data": {
            "title": "Unauthenticated Remote Execution & Data Exfiltration",
            "summary": "Adversary accessed corporate controller and transferred files via DNS",
            "affected_assets": ["srv-build-01.corp.internal"],
            "affected_users": ["alice"],
            "techniques": ["T1190", "T1048"],
        },
        "evidence_pool": {},
        "known_evidence_ids": ["EV-001", "EV-002"],
        "hypotheses": [],
        "findings": [],
        "threat_intel": {},
        "similar_past_incidents": [],
        "institutional_memory_briefing": None,
        "mitre_mapping": [],
        "evidence_validation": {},
        "risk_assessment": {},
        "final_report": {},
        "trace": [],
        "budget_usage": {"tokens_used": 0, "tool_calls_count": 0, "start_time": 0.0},
        "current_step": "init",
        "next_agent": "investigation_agent",
        "is_complete": False,
        "error": None,
    }

    updated_state = investigation_agent(state)

    assert "similar_past_incidents" in updated_state
    assert len(updated_state["similar_past_incidents"]) > 0
    assert updated_state["institutional_memory_briefing"] is not None
    assert "INSTITUTIONAL SOC MEMORY PRECEDENT:" in updated_state["institutional_memory_briefing"]

    # Verify recurrent pattern hypothesis was injected
    recurrent_hyp = [h for h in updated_state["hypotheses"] if "Recurrent Intrusion Pattern" in h["title"]]
    assert len(recurrent_hyp) == 1
    assert recurrent_hyp[0]["status"] == "VALIDATED_BY_MEMORY"


def test_feedback_api_endpoints(client: TestClient, auth_headers: dict):
    """Test the full REST API surface for Feedback and Institutional Memory."""

    # 1. Query Similar Incidents
    res1 = client.get(
        "/api/v1/feedback/similar-incidents?q=password+spraying+M365",
        headers=auth_headers,
    )
    assert res1.status_code == 200
    data1 = res1.json()
    assert data1["total_matches"] >= 1
    assert "INC-2025-0019" in [m["incident_id"] for m in data1["matches"]]

    # 2. Record Feedback via API
    feedback_payload = {
        "target_type": "ALERT",
        "target_id": "ALT-API-TEST-01",
        "feedback_type": "FALSE_POSITIVE",
        "original_value": "UNDECIDED",
        "adjusted_value": "FALSE_POSITIVE",
        "rule_id": "DET-API-TEST",
        "notes": "API test feedback false positive signal",
    }
    res2 = client.post(
        "/api/v1/feedback/",
        json=feedback_payload,
        headers=auth_headers,
    )
    assert res2.status_code == 201
    data2 = res2.json()
    assert data2["feedback_type"] == "FALSE_POSITIVE"
    assert data2["rule_id"] == "DET-API-TEST"

    # 3. Get Tuning Stats
    res3 = client.get("/api/v1/feedback/tuning-stats", headers=auth_headers)
    assert res3.status_code == 200
    data3 = res3.json()
    assert "total_feedback_signals" in data3
    assert "rule_tuning_stats" in data3
    assert data3["total_feedback_signals"] >= 1
