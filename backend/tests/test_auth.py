def test_login_success(client):
    response = client.post(
        "/api/v1/auth/login",
        json={"username": "analyst", "password": "AnalystPass123!"},
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert "SOC_ANALYST" in data["roles"]
    assert data["username"] == "analyst"


def test_login_invalid_password(client):
    response = client.post(
        "/api/v1/auth/login",
        json={"username": "analyst", "password": "WrongPassword123!"},
    )
    assert response.status_code == 401
    data = response.json()
    assert data["error"]["code"] == "AUTHENTICATION_FAILED"
    assert "request_id" in data["error"]


def test_get_me_authenticated(client, analyst_token):
    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["username"] == "analyst"
    assert any(r["name"] == "SOC_ANALYST" for r in data["roles"])


def test_get_me_unauthenticated(client):
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401
