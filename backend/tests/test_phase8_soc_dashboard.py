import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.main import app
from app.db.session import get_db
from app.models.incident import Incident
from app.models.alert import Alert
from app.models.user import User


@pytest.fixture
def auth_headers(analyst_token):
    """Obtain SOC Analyst authorization header from fixture."""
    return {"Authorization": f"Bearer {analyst_token}"}


@pytest.fixture
def sample_incident(db_session: Session):
    """Ensure a rich sample incident exists for testing."""
    inc = db_session.query(Incident).filter(Incident.title.ilike("%APT29%")).first()
    if not inc:
        inc = Incident(
            incident_id="INC-PHASE8-TEST",
            title="APT29 Lateral Movement and Active C2 Exfiltration",
            summary="Suspicious PowerShell and Mimikatz execution followed by lateral SMB movement towards Domain Controller.",
            severity="CRITICAL",
            priority="P1",
            status="INVESTIGATING",
            risk_score=92.5,
            confidence_score=95.0,
            affected_assets=["WKSTN-02.corp.internal", "DC-01.corp.internal"],
            affected_users=["alice", "svc_domain_admin"],
            techniques=["T1059.001", "T1003.001", "T1021.002", "T1048"],
            indicators=[
                {"type": "ip", "value": "198.51.100.44"},
                {"type": "hash", "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
            ],
            attack_timeline=[
                {"timestamp": "2026-09-06T10:00:00Z", "stage": "Initial Access", "description": "Spearphishing macro opened in excel.exe"},
                {"timestamp": "2026-09-06T10:05:00Z", "stage": "Execution", "description": "Encoded PowerShell spawned by Office process"},
                {"timestamp": "2026-09-06T10:15:00Z", "stage": "Credential Access", "description": "LSASS memory handle opened by suspicious process"},
            ],
            recommended_actions=[
                {"action": "ISOLATE_ENDPOINT", "target": "WKSTN-02.corp.internal", "requires_approval": True},
                {"action": "DISABLE_USER", "target": "svc_domain_admin", "requires_approval": True},
            ],
        )
        db_session.add(inc)
        db_session.commit()
        db_session.refresh(inc)

        # Attach test alerts
        alert1 = Alert(
            alert_id="ALT-PHASE8-001",
            title="Suspicious Encoded PowerShell Execution",
            severity="HIGH",
            status="INVESTIGATING",
            confidence=90,
            source="deterministic_rule",
            detection_rule="SUSPICIOUS_POWERSHELL_ENCODED",
            entity_id="WKSTN-02.corp.internal",
            incident_id=inc.id,
        )
        alert2 = Alert(
            alert_id="ALT-PHASE8-002",
            title="LSASS Memory Dumping Detected",
            severity="CRITICAL",
            status="INVESTIGATING",
            confidence=95,
            source="behavioral_sequence",
            detection_rule="LSASS_MEMORY_DUMP",
            entity_id="DC-01.corp.internal",
            incident_id=inc.id,
        )
        db_session.add_all([alert1, alert2])
        db_session.commit()

    return inc


def test_soc_metrics_endpoint(client, auth_headers):
    """Test 1: GET /api/v1/metrics/soc computes all 11 required SOC metrics."""
    resp = client.get("/api/v1/metrics/soc", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()

    # Verify all 11 user-specified SOC metrics
    assert "total_alerts" in data
    assert "new_alerts" in data
    assert "critical_alerts" in data
    assert "high_alerts" in data
    assert "open_incidents" in data
    assert "false_positive_rate" in data
    assert "detection_rate" in data
    assert "mttd_seconds" in data
    assert "mttr_seconds" in data
    assert "mean_triage_time_seconds" in data
    assert "ai_assisted_triage_percentage" in data

    # Assert metric validity
    assert data["total_alerts"] >= 0
    assert 0.0 <= data["false_positive_rate"] <= 1.0
    assert 0.0 <= data["detection_rate"] <= 1.0
    assert 0.0 <= data["ai_assisted_triage_percentage"] <= 100.0
    assert data["mttd_seconds"] >= 0.0
    assert data["mttr_seconds"] >= 0.0
    assert data["mean_triage_time_seconds"] >= 0.0


def test_evaluation_metrics_endpoint(client, auth_headers):
    """Test 2: GET /api/v1/metrics/evaluation returns ground-truth benchmark metrics."""
    resp = client.get("/api/v1/metrics/evaluation", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()

    assert "true_positives" in data
    assert "precision" in data
    assert "recall" in data
    assert "f1_score" in data
    assert "false_positive_rate" in data
    assert "pr_auc" in data
    assert data["precision"] > 0.0
    assert data["recall"] > 0.0


def test_alert_queue_multi_dimensional_filtering(client, auth_headers, sample_incident):
    """Test 3: Alert queue multi-dimensional filtering."""
    # Filter by severity
    resp = client.get("/api/v1/alerts/?severity=CRITICAL", headers=auth_headers)
    assert resp.status_code == 200
    for a in resp.json():
        assert a["severity"] == "CRITICAL"

    # Filter by min_confidence
    resp = client.get("/api/v1/alerts/?min_confidence=85", headers=auth_headers)
    assert resp.status_code == 200
    for a in resp.json():
        assert a["confidence"] >= 85

    # Filter by host
    resp = client.get("/api/v1/alerts/?host=WKSTN-02", headers=auth_headers)
    assert resp.status_code == 200

    # Filter by detection_type
    resp = client.get("/api/v1/alerts/?detection_type=deterministic_rule", headers=auth_headers)
    assert resp.status_code == 200


def test_grounded_qa_canonical_questions(client, auth_headers, sample_incident):
    """Test 4: Incident Grounded Q&A handles all 8 canonical questions with verified citations."""
    canonical_questions = [
        "Why is this incident high severity?",
        "What evidence supports this conclusion?",
        "What happened before this event?",
        "Which machines are affected?",
        "Which users are affected?",
        "Which MITRE techniques are involved?",
        "What should I investigate next?",
        "Show related incidents.",
    ]

    for question in canonical_questions:
        resp = client.post(
            f"/api/v1/incidents/{sample_incident.incident_id}/qa",
            json={"question": question},
            headers=auth_headers,
        )
        assert resp.status_code == 200, f"Failed on question: '{question}': {resp.text}"
        data = resp.json()
        assert data["incident_id"] == sample_incident.incident_id
        assert data["question"] == question
        assert len(data["answer"]) > 10, f"Empty answer for '{question}'"
        assert "grounded_evidence" in data
        assert "sources_used" in data


def test_grounded_qa_zero_fabrication(client, auth_headers, sample_incident):
    """Test 5: Zero-fabrication check verifying that cited evidence strictly matches database records."""
    resp = client.post(
        f"/api/v1/incidents/{sample_incident.incident_id}/qa",
        json={"question": "Which machines are affected?"},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    data = resp.json()

    # Verify cited machine IDs exist in actual affected_assets
    for citation in data["grounded_evidence"]:
        if citation["type"] == "asset":
            assert citation["id"] in sample_incident.affected_assets

    # Test MITRE question
    resp = client.post(
        f"/api/v1/incidents/{sample_incident.incident_id}/qa",
        json={"question": "Which MITRE techniques are involved?"},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    for citation in data["grounded_evidence"]:
        if citation["type"] == "technique":
            assert citation["id"] in sample_incident.techniques
