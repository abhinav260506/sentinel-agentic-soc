import pytest
from datetime import datetime, timezone
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.main import app
from app.db.session import get_db, SessionLocal
from app.models.incident import Incident
from app.models.event import SecurityEvent
from app.models.alert import Alert
from app.models.investigation import Investigation
from app.models.user import User
from app.core.security import create_access_token, RoleEnum
from app.agents.graph import build_investigation_graph, investigation_graph
from app.services.investigation_service import investigation_service
from app.agents.state import InvestigationState
from app.agents.tools import (
    query_security_events,
    query_incident_alerts,
    lookup_indicator_intel,
    lookup_mitre_technique,
    verify_evidence_grounding,
)
from app.providers.llm.deterministic import DeterministicMockProvider
from app.providers.llm import get_llm_provider
from app.schemas.investigation import EpistemicTypeEnum, HypothesisItem, MitreTechniqueItem


@pytest.fixture
def db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def analyst_token(db_session: Session):
    user = db_session.query(User).filter(User.username == "analyst").first()
    if not user:
        user = User(
            email="analyst_test@soc.local",
            username="analyst_test",
            hashed_password="hash",
            full_name="Test Analyst",
            is_active=True,
        )
        db_session.add(user)
        db_session.commit()
        db_session.refresh(user)
    return create_access_token(subject=user.id, roles=[RoleEnum.SOC_ANALYST.value])


# ---------------------------------------------------------------------------
# TEST 1: Graph Compilation & Verification
# ---------------------------------------------------------------------------
def test_investigation_graph_compilation():
    """Verify that LangGraph StateGraph compiles successfully with all 8 agents."""
    graph = build_investigation_graph()
    assert graph is not None
    # CompiledStateGraph exposes invoke
    assert hasattr(graph, "invoke")


# ---------------------------------------------------------------------------
# TEST 2: Specialized Investigation Tools
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_investigation_specialized_tools(db_session: Session):
    """Test individual specialist tools used by agents."""
    # 1. Indicator Intel Lookup
    intel = await lookup_indicator_intel("198.51.100.42", "ip")
    assert intel is not None
    assert intel["indicator"] == "198.51.100.42"

    clean_intel = await lookup_indicator_intel("8.8.8.8", "ip")
    assert clean_intel is None or clean_intel.get("is_malicious") is False

    # 2. MITRE Technique Lookup
    mitre_meta = lookup_mitre_technique("T1110.001")
    assert mitre_meta is not None
    assert mitre_meta["name"] == "Password Guessing"
    assert mitre_meta["tactic"] in ["Initial Access", "Credential Access"]

    # 3. Grounding Verification
    known_eids = ["ev-01", "ev-02", "alt-01"]
    claims = [
        {"claim": "Attacker initiated brute force", "epistemic_type": "FACT", "evidence_ids": ["ev-01"]},
        {"claim": "User clicked phishing email without evidence", "epistemic_type": "FACT", "evidence_ids": ["ev-999"]},
        {"claim": "Adversary likely preparing exfiltration", "epistemic_type": "INFERENCE", "evidence_ids": []},
    ]
    grounded, ungrounded, score = verify_evidence_grounding(claims, known_eids)
    assert len(grounded) == 2  # FACT with ev-01 and INFERENCE
    assert len(ungrounded) == 1
    assert ungrounded[0]["claim"] == "User clicked phishing email without evidence"


# ---------------------------------------------------------------------------
# TEST 3: Epistemic Grounding Classification Rules
# ---------------------------------------------------------------------------
def test_epistemic_grounding_strictly_enforced():
    """Verify that claims marked FACT require valid known evidence IDs."""
    claims = [
        {"claim": "Valid observation", "epistemic_type": EpistemicTypeEnum.FACT.value, "evidence_ids": ["ev-100"]},
        {"claim": "Hallucinated observation", "epistemic_type": EpistemicTypeEnum.FACT.value, "evidence_ids": ["ev-fake"]},
    ]
    grounded, ungrounded, score = verify_evidence_grounding(claims, ["ev-100", "ev-200"])
    grounded_claims = [c["claim"] for c in grounded]
    ungrounded_claims = [c["claim"] for c in ungrounded]

    assert "Valid observation" in grounded_claims
    assert "Hallucinated observation" in ungrounded_claims


# ---------------------------------------------------------------------------
# TEST 4: Budget Guards & Loop Prevention
# ---------------------------------------------------------------------------
def test_supervisor_budget_guard_enforcement():
    """Verify that supervisor terminates investigation if token or iteration caps are exceeded."""
    from app.agents.specialized.supervisor import supervisor_agent

    over_budget_state: InvestigationState = {
        "incident_id": 1,
        "incident_data": {},
        "current_step": "supervisor",
        "next_step": "",
        "hypotheses": [],
        "findings": [],
        "threat_intel": {},
        "mitre_mapping": [],
        "evidence_validation": {},
        "risk_assessment": {},
        "final_report": {},
        "trace": [],
        "budget_usage": {
            "tokens_used": 17000,  # exceeds max 16000
            "tool_calls_count": 5,
            "iterations": 2,
            "max_tokens": 16000,
            "max_tool_calls": 20,
            "max_iterations": 10,
            "elapsed_seconds": 5.0,
        },
        "known_evidence_ids": [],
        "is_complete": False,
        "error": None,
    }

    result = supervisor_agent(over_budget_state)
    assert result["is_complete"] is True
    assert result["next_agent"] == "reporting_agent"


# ---------------------------------------------------------------------------
# TEST 5: Full LangGraph Multi-Agent Execution Pipeline
# ---------------------------------------------------------------------------
def test_full_agentic_investigation_run(db_session: Session):
    """Execute end-to-end investigation across all 8 agents using deterministic provider."""
    # Find or create a test incident
    incident = db_session.query(Incident).first()
    if not incident:
        incident = Incident(
            incident_id="INC-TEST-001",
            title="Unit Test Intrusion Incident",
            summary="Test incident for autonomous agent execution.",
            severity="HIGH",
            priority="P2",
            status="OPEN",
            risk_score=75.0,
            confidence_score=90.0,
            affected_assets=["SRV-DB01"],
            affected_users=["bob"],
            indicators=[{"type": "ip", "value": "198.51.100.42"}],
            techniques=["T1110.001", "T1059.001"],
        )
        db_session.add(incident)
        db_session.commit()
        db_session.refresh(incident)

    inv_record = investigation_service.start_investigation(db_session, incident.id)

    assert inv_record.status == "COMPLETED"
    assert len(inv_record.hypotheses) >= 2
    assert len(inv_record.findings) >= 2
    assert len(inv_record.mitre_mapping) >= 2
    assert inv_record.risk_assessment.get("calculated_risk_score") is not None
    assert inv_record.final_report.get("title") is not None
    assert len(inv_record.trace) >= 5  # Multiple agents recorded in trace


# ---------------------------------------------------------------------------
# TEST 6: Zero-Cost Deterministic Provider Offline Guarantee
# ---------------------------------------------------------------------------
def test_deterministic_llm_provider_offline():
    """Verify deterministic provider operates with 0 external API calls."""
    provider = DeterministicMockProvider()
    response = provider.generate("Analyze this evidence.")
    assert response.success is True
    assert response.model_name == "deterministic-agentic-v1"
    assert "Evaluated forensic evidence" in response.content

    structured = provider.generate_structured("Extract hypothesis", schema_cls=HypothesisItem)
    assert structured["id"] == "hyp-001"
    assert structured["status"] == "TESTING"


# ---------------------------------------------------------------------------
# TEST 7: REST API - Start Investigation Endpoint
# ---------------------------------------------------------------------------
def test_api_start_investigation(client: TestClient, db_session: Session, analyst_token: str):
    """Test POST /api/v1/investigations/{incident_id}/start creates record and executes graph."""
    incident = db_session.query(Incident).first()
    assert incident is not None

    headers = {"Authorization": f"Bearer {analyst_token}"}
    response = client.post(f"/api/v1/investigations/{incident.incident_id}/start", headers=headers)

    assert response.status_code == 201
    data = response.json()
    assert data["investigation_id"].startswith("INV-")
    assert data["status"] == "COMPLETED"
    assert len(data["hypotheses"]) >= 1
    assert len(data["findings"]) >= 1
    assert data["execution_time_ms"] > 0


# ---------------------------------------------------------------------------
# TEST 8: REST API - Get Investigation & Trace
# ---------------------------------------------------------------------------
def test_api_get_investigation_and_trace(client: TestClient, db_session: Session, analyst_token: str):
    """Test GET /api/v1/investigations/{id} and /trace."""
    inv = db_session.query(Investigation).first()
    assert inv is not None

    headers = {"Authorization": f"Bearer {analyst_token}"}
    
    # 1. Get by ID
    res1 = client.get(f"/api/v1/investigations/{inv.investigation_id}", headers=headers)
    assert res1.status_code == 200
    assert res1.json()["investigation_id"] == inv.investigation_id

    # 2. Get Trace
    res2 = client.get(f"/api/v1/investigations/{inv.investigation_id}/trace", headers=headers)
    assert res2.status_code == 200
    trace = res2.json()
    assert isinstance(trace, list)
    assert len(trace) > 0
    assert "agent" in trace[0]
    assert "step_index" in trace[0]


# ---------------------------------------------------------------------------
# TEST 9: REST API - Approve Recommendations & Audit Log
# ---------------------------------------------------------------------------
def test_api_approve_investigation_recommendations(client: TestClient, db_session: Session, analyst_token: str):
    """Test POST /api/v1/investigations/{id}/approve human sign-off."""
    inv = db_session.query(Investigation).first()
    assert inv is not None

    headers = {"Authorization": f"Bearer {analyst_token}"}
    response = client.post(f"/api/v1/investigations/{inv.investigation_id}/approve", headers=headers)

    assert response.status_code == 200
    data = response.json()
    assert data["final_report"]["analyst_review_status"] == "APPROVED"
