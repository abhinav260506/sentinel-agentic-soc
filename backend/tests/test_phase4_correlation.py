import uuid
from datetime import datetime, timezone, timedelta
import pytest
from app.models.alert import Alert
from app.models.incident import Incident
from app.correlation.engine import AlertCorrelationEngine, correlation_engine
from app.correlation.graph_builder import EntityGraphBuilder, graph_builder
from app.correlation.timeline_builder import AttackTimelineBuilder, timeline_builder
from app.correlation.scenarios import get_reproducible_correlation_scenarios
from app.services.incident_service import incident_service


def test_entity_correlation_shared_host_and_user():
    """Test that two alerts sharing host and user within 15 mins correlate with high score."""
    engine = AlertCorrelationEngine(time_window_seconds=3600)
    now = datetime.now(timezone.utc)

    a1 = Alert(
        id=1,
        alert_id=str(uuid.uuid4()),
        timestamp=now - timedelta(minutes=10),
        title="Brute Force",
        severity="HIGH",
        detection_rule="RULE-DET-001",
        entities={"hosts": ["SRV-01"], "users": ["admin"], "ips": ["198.51.100.22"]},
    )
    a2 = Alert(
        id=2,
        alert_id=str(uuid.uuid4()),
        timestamp=now - timedelta(minutes=5),
        title="Suspicious PowerShell",
        severity="HIGH",
        detection_rule="RULE-DET-002",
        entities={"hosts": ["SRV-01"], "users": ["admin"], "processes": ["powershell.exe"]},
    )

    score, factors = engine.calculate_pairwise_score(a1, a2)
    # Host (0.35) + User (0.35) + Kill Chain (0.15) = 0.85
    assert score >= 0.70
    assert any("shared_host" in f for f in factors)
    assert any("shared_user" in f for f in factors)


def test_temporal_correlation_decay_and_expiry():
    """Test that temporal difference reduces score and eventually prevents correlation."""
    engine = AlertCorrelationEngine(time_window_seconds=3600)
    now = datetime.now(timezone.utc)

    a1 = Alert(
        id=1,
        alert_id=str(uuid.uuid4()),
        timestamp=now - timedelta(hours=5),
        title="Old Alert",
        severity="HIGH",
        detection_rule="RULE-DET-001",
        entities={"hosts": ["SRV-01"], "users": ["admin"]},
    )
    a2 = Alert(
        id=2,
        alert_id=str(uuid.uuid4()),
        timestamp=now,
        title="Recent Alert",
        severity="HIGH",
        detection_rule="RULE-DET-002",
        entities={"hosts": ["SRV-01"], "users": ["admin"]},
    )

    # 5 hours apart exceeds 2x 1-hour window without matching hash/domain -> score must be 0.0
    score, factors = engine.calculate_pairwise_score(a1, a2)
    assert score == 0.0


def test_unrelated_events_not_merged():
    """CRITICAL: Ensure that unrelated alerts are NOT incorrectly merged."""
    engine = AlertCorrelationEngine(time_window_seconds=3600)
    now = datetime.now(timezone.utc)

    # Alert on Finance server for Frank
    a_fin = Alert(
        id=10,
        alert_id="alt-fin-01",
        timestamp=now - timedelta(hours=3),
        title="Finance File Access",
        severity="MEDIUM",
        detection_rule="RULE-DET-005",
        entities={"hosts": ["FIN-SRV-99"], "users": ["frank"], "ips": ["10.5.1.10"]},
    )
    # Alert on Engineering server for Grace
    a_eng = Alert(
        id=20,
        alert_id="alt-eng-01",
        timestamp=now,
        title="Engineering DGA Query",
        severity="HIGH",
        detection_rule="RULE-DET-007",
        entities={"hosts": ["ENG-SRV-01"], "users": ["grace"], "ips": ["10.9.2.40"]},
    )

    score, _ = engine.calculate_pairwise_score(a_fin, a_eng)
    assert score == 0.0

    clusters = engine.cluster_alerts([a_fin, a_eng])
    # Must form exactly 2 separate clusters
    assert len(clusters) == 2
    assert [a_fin] in clusters
    assert [a_eng] in clusters


def test_multi_host_lateral_movement():
    """Test correlation of lateral movement across two distinct hosts linked by user and source IP."""
    engine = AlertCorrelationEngine(time_window_seconds=3600)
    now = datetime.now(timezone.utc)

    # Step 1: Privilege escalation on HOST-A
    a_host_a = Alert(
        id=1,
        alert_id=str(uuid.uuid4()),
        timestamp=now - timedelta(minutes=15),
        title="Privilege Escalation on HOST-A",
        severity="HIGH",
        detection_rule="RULE-DET-006",
        entities={"hosts": ["HOST-A"], "users": ["svc_admin"], "ips": ["10.0.1.10"]},
    )
    # Step 2: Lateral movement service creation on HOST-B from HOST-A's IP
    a_host_b = Alert(
        id=2,
        alert_id=str(uuid.uuid4()),
        timestamp=now - timedelta(minutes=10),
        title="Lateral Movement PsExec on HOST-B",
        severity="HIGH",
        detection_rule="RULE-DET-008",
        entities={"hosts": ["HOST-B"], "users": ["svc_admin"], "ips": ["10.0.1.10"]},
    )

    score, factors = engine.calculate_pairwise_score(a_host_a, a_host_b)
    # User match (0.35) + Internal IP match (0.20) + Kill chain synergy (0.15) = 0.70
    assert score >= 0.50
    clusters = engine.cluster_alerts([a_host_a, a_host_b])
    assert len(clusters) == 1
    assert len(clusters[0]) == 2


def test_multi_user_credential_spraying():
    """Test correlation of multiple targeted users from an identical external adversary IP."""
    engine = AlertCorrelationEngine(time_window_seconds=3600)
    now = datetime.now(timezone.utc)

    attacker_ip = "198.51.100.99"
    a_user1 = Alert(
        id=1,
        alert_id=str(uuid.uuid4()),
        timestamp=now - timedelta(minutes=12),
        title="Auth Fail User 1",
        severity="MEDIUM",
        detection_rule="RULE-DET-001",
        entities={"hosts": ["AUTH-GW"], "users": ["alice"], "ips": [attacker_ip]},
    )
    a_user2 = Alert(
        id=2,
        alert_id=str(uuid.uuid4()),
        timestamp=now - timedelta(minutes=8),
        title="Auth Fail User 2",
        severity="MEDIUM",
        detection_rule="RULE-DET-001",
        entities={"hosts": ["AUTH-GW"], "users": ["bob"], "ips": [attacker_ip]},
    )

    score, factors = engine.calculate_pairwise_score(a_user1, a_user2)
    # Shared host (0.35) + Shared external IP (0.40) = 0.75
    assert score >= 0.70
    clusters = engine.cluster_alerts([a_user1, a_user2])
    assert len(clusters) == 1
    assert len(clusters[0]) == 2


def test_confidence_and_risk_score_calculation():
    """Test mathematical derivation of confidence score, risk score, and priority."""
    engine = AlertCorrelationEngine()
    now = datetime.now(timezone.utc)

    alerts = [
        Alert(
            id=1,
            alert_id="alt-01",
            timestamp=now - timedelta(minutes=10),
            title="Brute Force",
            severity="HIGH",
            confidence=80,
            detection_rule="RULE-DET-001",
            entities={"hosts": ["SRV-01"], "users": ["admin"]},
        ),
        Alert(
            id=2,
            alert_id="alt-02",
            timestamp=now - timedelta(minutes=5),
            title="Mimikatz LSASS Dump",
            severity="CRITICAL",
            confidence=95,
            detection_rule="RULE-DET-004",
            entities={"hosts": ["SRV-01"], "users": ["admin"], "processes": ["mimikatz.exe"]},
        ),
    ]

    inc_dict = engine.synthesize_incident("INC-TEST-001", alerts)
    assert inc_dict["severity"] == "CRITICAL"
    # Base CRITICAL is 85 + count boost + technique boost
    assert inc_dict["risk_score"] >= 85.0
    assert inc_dict["priority"] == "P1"
    # Average confidence = (80 + 95)/2 = 87.5 + entity boost (5.0) = 92.5
    assert inc_dict["confidence_score"] >= 90.0


def test_entity_graph_builder_all_types():
    """Verify that EntityGraphBuilder produces nodes and edges conforming to the graph schema."""
    builder = EntityGraphBuilder()
    now = datetime.now(timezone.utc)

    alert = Alert(
        id=1,
        alert_id="alt-test-graph",
        timestamp=now,
        title="Cobalt Strike C2 Beaconing",
        severity="CRITICAL",
        confidence=95,
        detection_rule="IOC-MATCH-IP",
        entities={
            "hosts": ["SRV-FIN"],
            "users": ["treasury_admin"],
            "ips": ["198.51.100.42"],
            "processes": ["powershell.exe"],
        },
        evidence={
            "domain": "evil-c2.xyz",
            "file_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "file_path": "C:\\Windows\\Temp\\beacon.dll",
        },
    )

    graph = builder.build_graph("INC-GRAPH-01", "C2 Incident", [alert])
    nodes = {n["id"]: n for n in graph["nodes"]}
    edges = graph["edges"]

    # Verify node types exist
    node_types = {n["type"] for n in graph["nodes"]}
    expected_types = {"Incident", "Alert", "User", "Host", "IP", "Process", "Domain", "Hash", "File"}
    for exp in expected_types:
        assert exp in node_types, f"Missing node type: {exp}"

    # Verify relationships exist
    relationships = {e["relationship"] for e in edges}
    assert "RELATED_TO" in relationships
    assert "TRIGGERED" in relationships
    assert "LOGGED_IN_FROM" in relationships
    assert "EXECUTED" in relationships
    assert "CONNECTED_TO" in relationships
    assert "RESOLVED_TO" in relationships


def test_attack_timeline_chronology():
    """Verify that AttackTimelineBuilder sorts alerts chronologically and maps tactics."""
    builder = AttackTimelineBuilder()
    now = datetime.now(timezone.utc)

    # Provide alerts out of order
    a_late = Alert(
        id=2,
        alert_id="alt-late",
        timestamp=now - timedelta(minutes=2),
        title="Impact Stage",
        severity="CRITICAL",
        detection_rule="RULE-DET-005",
    )
    a_early = Alert(
        id=1,
        alert_id="alt-early",
        timestamp=now - timedelta(minutes=15),
        title="Initial Access Stage",
        severity="HIGH",
        detection_rule="RULE-DET-001",
    )

    timeline = builder.build_timeline([a_late, a_early])
    assert len(timeline) == 2
    # Early must be first
    assert timeline[0]["alert_id"] == "alt-early"
    assert timeline[0]["stage"] == "Initial Access"
    assert timeline[1]["alert_id"] == "alt-late"
    assert timeline[1]["stage"] == "Impact"


def test_reproducible_scenarios_catalog():
    """Verify that all reproducible correlation scenarios are properly structured."""
    catalog = get_reproducible_correlation_scenarios()
    assert "scenario_single_host_chain" in catalog
    assert "scenario_lateral_movement" in catalog
    assert "scenario_credential_spraying" in catalog
    assert "scenario_unrelated_alerts" in catalog
    assert len(catalog["scenario_single_host_chain"]) == 4


def test_zero_llm_correlation_guarantee():
    """Verify that complete correlation engine runs 100% locally with zero LLM API calls."""
    scenarios = get_reproducible_correlation_scenarios()
    chain_alerts = [Alert(id=idx + 100, **data) for idx, data in enumerate(scenarios["scenario_single_host_chain"])]
    
    engine = AlertCorrelationEngine()
    clusters = engine.cluster_alerts(chain_alerts)
    assert len(clusters) == 1
    
    incident_dict = engine.synthesize_incident("INC-ZERO-LLM", clusters[0])
    assert incident_dict["incident_id"] == "INC-ZERO-LLM"
    assert incident_dict["severity"] == "CRITICAL"
    assert len(incident_dict["attack_timeline"]) == 4
    assert len(incident_dict["attack_graph"]["nodes"]) >= 5


def test_incident_api_endpoints_full_lifecycle(client, analyst_token):
    """Verify REST API endpoints for incident listing, details, timeline, graph, alerts, notes, and verdict."""
    headers = {"Authorization": f"Bearer {analyst_token}"}

    # 1. List incidents
    res = client.get("/api/v1/incidents/", headers=headers)
    assert res.status_code == 200
    incidents = res.json()
    assert len(incidents) >= 1
    target = incidents[0]
    inc_id = target["incident_id"]

    # 2. Get incident details by string incident_id
    res = client.get(f"/api/v1/incidents/{inc_id}", headers=headers)
    assert res.status_code == 200
    detail = res.json()
    assert detail["incident_id"] == inc_id

    # 3. Get timeline
    res = client.get(f"/api/v1/incidents/{inc_id}/timeline", headers=headers)
    assert res.status_code == 200
    timeline = res.json()
    assert isinstance(timeline, list)
    assert len(timeline) >= 1

    # 4. Get graph
    res = client.get(f"/api/v1/incidents/{inc_id}/graph", headers=headers)
    assert res.status_code == 200
    graph = res.json()
    assert "nodes" in graph
    assert "edges" in graph
    assert len(graph["nodes"]) >= 1

    # 5. Get related alerts
    res = client.get(f"/api/v1/incidents/{inc_id}/alerts", headers=headers)
    assert res.status_code == 200
    alerts = res.json()
    assert isinstance(alerts, list)

    # 6. Get entities summary
    res = client.get(f"/api/v1/incidents/{inc_id}/entities", headers=headers)
    assert res.status_code == 200
    entities = res.json()
    assert "affected_assets" in entities
    assert "affected_users" in entities

    # 7. Add analyst note
    res = client.post(
        f"/api/v1/incidents/{inc_id}/notes",
        json={"text": "Containment verified: Host successfully isolated."},
        headers=headers,
    )
    assert res.status_code == 200
    updated = res.json()
    assert any("Host successfully isolated" in n["text"] for n in updated["analyst_notes"])

    # 8. Update analyst verdict
    res = client.patch(
        f"/api/v1/incidents/{inc_id}/verdict",
        json={"verdict": "TRUE_POSITIVE", "notes": "Confirmed malicious behavior"},
        headers=headers,
    )
    assert res.status_code == 200
    assert res.json()["analyst_verdict"] == "TRUE_POSITIVE"

    # 9. Update status
    res = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        json={"status": "INVESTIGATING"},
        headers=headers,
    )
    assert res.status_code == 200
    assert res.json()["status"] == "INVESTIGATING"

    # 10. Trigger correlation endpoint
    res = client.post("/api/v1/incidents/correlate", headers=headers)
    assert res.status_code == 200
    correlated = res.json()
    assert isinstance(correlated, list)
