def test_list_events(client, analyst_token):
    response = client.get(
        "/api/v1/events/",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert response.status_code == 200
    events = response.json()
    assert isinstance(events, list)
    assert len(events) >= 1


def test_list_incidents(client, analyst_token):
    response = client.get(
        "/api/v1/incidents/",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert response.status_code == 200
    incidents = response.json()
    assert isinstance(incidents, list)
    assert len(incidents) >= 1
    # Check the seeded attack incident
    first = incidents[0]
    assert "Credential Compromise" in first["title"]
    assert first["risk_score"] == 92
    assert "T1110 (Brute Force)" in first["mitre_tactics"]
    assert "alice" in first["blast_radius"]["users"]


def test_list_alerts(client, analyst_token):
    response = client.get(
        "/api/v1/alerts/",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert response.status_code == 200
    alerts = response.json()
    assert isinstance(alerts, list)
    assert len(alerts) >= 4
