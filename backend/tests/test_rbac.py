def test_admin_can_access_users(client, admin_token):
    response = client.get(
        "/api/v1/users/",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert response.status_code == 200
    users = response.json()
    assert len(users) >= 5


def test_analyst_cannot_access_users(client, analyst_token):
    response = client.get(
        "/api/v1/users/",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "PERMISSION_DENIED"


def test_engineer_can_ingest_telemetry(client, engineer_token):
    event_payload = {
        "events": [
            {
                "event_type": "process_creation",
                "source": "crowdstrike_edr",
                "severity": "LOW",
                "host": "TEST-HOST-01",
                "user": "test_user",
                "process_name": "notepad.exe",
            }
        ]
    }
    response = client.post(
        "/api/v1/events/ingest",
        json=event_payload,
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert response.status_code == 201
    data = response.json()
    assert len(data) == 1
    assert data[0]["host"] == "TEST-HOST-01"


def test_auditor_cannot_ingest_telemetry(client, auditor_token):
    event_payload = {
        "events": [
            {
                "event_type": "process_creation",
                "source": "crowdstrike_edr",
                "host": "TEST-HOST-01",
            }
        ]
    }
    response = client.post(
        "/api/v1/events/ingest",
        json=event_payload,
        headers={"Authorization": f"Bearer {auditor_token}"},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "PERMISSION_DENIED"


def test_auditor_can_view_audit_logs(client, auditor_token):
    response = client.get(
        "/api/v1/audit/",
        headers={"Authorization": f"Bearer {auditor_token}"},
    )
    assert response.status_code == 200
    logs = response.json()
    assert isinstance(logs, list)


def test_analyst_cannot_view_audit_logs(client, analyst_token):
    response = client.get(
        "/api/v1/audit/",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert response.status_code == 403
