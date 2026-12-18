def test_reject_empty_event_batch(client, engineer_token):
    response = client.post(
        "/api/v1/events/ingest",
        json={"events": []},
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_reject_missing_required_fields(client, engineer_token):
    response = client.post(
        "/api/v1/events/ingest",
        json={"events": [{"host": "HOST-01"}]},  # Missing event_type and source
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
