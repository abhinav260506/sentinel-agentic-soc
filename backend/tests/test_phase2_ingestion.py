import json
import pytest
from datetime import datetime, timezone, timedelta


def test_valid_single_event(client, engineer_token):
    payload = {
        "event_type": "process_creation",
        "source": "crowdstrike_edr",
        "severity": "MEDIUM",
        "host": "SEC-DEV-01",
        "user": "secadmin",
        "process_name": "cmd.exe",
        "command_line": "cmd.exe /c whoami",
        "trust_level": "TRUSTED",
    }
    response = client.post(
        "/api/v1/events/",
        json=payload,
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert response.status_code == 201
    data = response.json()
    assert data["host"] == "SEC-DEV-01"
    assert data["process_name"] == "cmd.exe"
    assert data["trust_level"] == "TRUSTED"
    assert data["event_id"] is not None


def test_valid_bulk_json_events(client, engineer_token):
    batch = [
        {
            "event_type": "dns_query",
            "source": "core_dns",
            "host": "HOST-A",
            "domain": "internal.corp",
        },
        {
            "event_type": "network_flow",
            "source": "palo_alto_fw",
            "source_ip": "10.0.1.5",
            "destination_ip": "10.0.2.10",
            "destination_port": 443,
        },
    ]
    response = client.post(
        "/api/v1/events/bulk",
        json=batch,
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert response.status_code == 200
    res = response.json()
    assert res["status"] == "success"
    assert res["accepted_count"] == 2
    assert res["rejected_count"] == 0
    assert len(res["event_ids"]) == 2


def test_valid_bulk_ndjson_events(client, engineer_token):
    ndjson_data = (
        '{"event_type": "dns_query", "source": "core_dns", "host": "NDJSON-01", "domain": "example.org"}\n'
        '{"event_type": "network_flow", "source": "palo_alto_fw", "source_ip": "10.0.9.1", "dest_ip": "10.0.9.2"}\n'
    )
    response = client.post(
        "/api/v1/events/bulk",
        content=ndjson_data,
        headers={
            "Authorization": f"Bearer {engineer_token}",
            "Content-Type": "application/x-ndjson",
        },
    )
    assert response.status_code == 200
    res = response.json()
    assert res["status"] == "success"
    assert res["accepted_count"] == 2


def test_all_source_normalizers(client, engineer_token):
    # 1. Windows Event Log
    win_res = client.post(
        "/api/v1/events/",
        json={"EventID": 4625, "TargetUserName": "target_bob", "Computer": "WIN-SRV", "IpAddress": "192.168.1.50"},
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert win_res.status_code == 201
    win_data = win_res.json()
    assert win_data["event_type"] == "authentication_failed"
    assert win_data["user"] == "target_bob"
    assert win_data["action"] == "FAILED_LOGIN"

    # 2. EDR Normalizer
    edr_res = client.post(
        "/api/v1/events/",
        json={"source": "crowdstrike_edr", "CommandLine": "powershell.exe -Enc XYZ", "ImageFileName": "powershell.exe", "aid": "agent-123"},
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert edr_res.status_code == 201
    edr_data = edr_res.json()
    assert edr_data["event_type"] == "suspicious_process_execution"
    assert edr_data["process_name"] == "powershell.exe"

    # 3. IAM Normalizer
    iam_res = client.post(
        "/api/v1/events/",
        json={"source": "okta_iam", "actor": {"alternateId": "john.doe@corp.com"}, "outcome": {"result": "SUCCESS"}, "eventType": "user.session.start"},
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert iam_res.status_code == 201
    assert iam_res.json()["user"] == "john.doe@corp.com"

    # 4. CloudTrail Normalizer
    cloud_res = client.post(
        "/api/v1/events/",
        json={"source": "aws_cloudtrail", "eventName": "CreateAccessKey", "eventSource": "iam.amazonaws.com", "userIdentity": {"userName": "dev-user"}},
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert cloud_res.status_code == 201
    cloud_data = cloud_res.json()
    assert cloud_data["event_type"] == "cloud_privilege_escalation"
    assert cloud_data["user"] == "dev-user"


def test_malformed_event_handling(client, engineer_token):
    # Batch with 1 valid event and 1 malformed event (timestamp far in future)
    future_time = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    mixed_batch = [
        {"event_type": "valid_event", "source": "test_src", "host": "VALID-HOST"},
        {"event_type": "bad_event", "source": "test_src", "timestamp": future_time},
    ]
    response = client.post(
        "/api/v1/events/bulk",
        json=mixed_batch,
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert response.status_code == 200
    res = response.json()
    assert res["status"] == "partial_success"
    assert res["accepted_count"] == 1
    assert res["rejected_count"] == 1
    assert len(res["errors"]) == 1
    assert res["errors"][0]["index"] == 1


def test_duplicate_events_idempotency(client, engineer_token):
    event = {
        "event_id": "unique-idemp-001",
        "event_type": "process_creation",
        "source": "edr",
        "host": "HOST-DUP-01",
        "command_line": "ping 127.0.0.1",
    }
    # First ingest
    res1 = client.post(
        "/api/v1/events/",
        json=event,
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert res1.status_code == 201

    # Second ingest of exact same event
    res2 = client.post(
        "/api/v1/events/bulk",
        json=[event],
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert res2.status_code == 200
    data = res2.json()
    assert data["duplicate_count"] == 1
    assert data["accepted_count"] == 0


def test_injection_attempt_sanitization(client, engineer_token):
    payload = {
        "event_type": "web_log",
        "source": "nginx",
        "host": "SRV-WEB\x00-INJECT",  # Null byte injection
        "command_line": "sh -c 'cat /etc/passwd; DROP TABLE security_events;--'",  # SQLi & command injection
        "user": "admin' OR '1'='1",
    }
    response = client.post(
        "/api/v1/events/",
        json=payload,
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert response.status_code == 201
    data = response.json()
    # Null byte should be stripped
    assert "\x00" not in data["host"]
    assert "SRV-WEB-INJECT" in data["host"]
    # Stored safely as data without executing
    assert "DROP TABLE" in data["command_line"]


def test_oversized_payload_rejection(client, engineer_token):
    # Command line exceeding max length
    oversized_cmd = "A" * 6000
    payload = {
        "event_type": "overflow_test",
        "source": "fuzzer",
        "command_line": oversized_cmd,
    }
    response = client.post(
        "/api/v1/events/",
        json=payload,
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert response.status_code == 201
    data = response.json()
    # Should be safely truncated with marker
    assert "[TRUNCATED]" in data["command_line"]
    assert len(data["command_line"]) <= 4096


def test_invalid_future_timestamp(client, engineer_token):
    future_time = (datetime.now(timezone.utc) + timedelta(days=10)).isoformat()
    payload = {
        "event_type": "time_attack",
        "source": "sensor",
        "timestamp": future_time,
    }
    response = client.post(
        "/api/v1/events/bulk",
        json=[payload],
        headers={"Authorization": f"Bearer {engineer_token}"},
    )
    assert response.status_code == 200
    res = response.json()
    assert res["rejected_count"] == 1
    assert "future" in res["errors"][0]["error"].lower()


def test_unauthorized_ingestion_rbac(client, auditor_token):
    response = client.post(
        "/api/v1/events/",
        json={"event_type": "unauthorized", "source": "rogue"},
        headers={"Authorization": f"Bearer {auditor_token}"},
    )
    assert response.status_code == 403


def test_pagination_and_filtering(client, analyst_token, engineer_token):
    # Ingest test host events
    test_events = [
        {"event_type": "auth", "source": "src1", "host": "PAGINATE-HOST", "user": "user1"},
        {"event_type": "auth", "source": "src1", "host": "PAGINATE-HOST", "user": "user2"},
        {"event_type": "auth", "source": "src1", "host": "PAGINATE-HOST", "user": "user3"},
    ]
    client.post(
        "/api/v1/events/bulk",
        json=test_events,
        headers={"Authorization": f"Bearer {engineer_token}"},
    )

    # Filter with limit=2
    res = client.get(
        "/api/v1/events/?host=PAGINATE-HOST&limit=2&offset=0",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert res.status_code == 200
    data = res.json()
    assert len(data) == 2

    # Offset=2
    res_offset = client.get(
        "/api/v1/events/?host=PAGINATE-HOST&limit=2&offset=2",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert res_offset.status_code == 200
    assert len(res_offset.json()) >= 1


def test_synthetic_scenarios_listing_and_replay(client, analyst_token):
    # 1. List scenarios
    res = client.get(
        "/api/v1/events/scenarios",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert res.status_code == 200
    scenarios = res.json()
    assert len(scenarios) == 10
    assert any(s["id"] == "scenario_01_brute_force" for s in scenarios)

    # 2. Replay scenario 1
    replay_res = client.post(
        "/api/v1/events/scenarios/scenario_01_brute_force/replay",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert replay_res.status_code == 200
    replay_data = replay_res.json()
    assert replay_data["accepted_count"] >= 1


def test_ingestion_metrics_endpoint(client, analyst_token):
    res = client.get(
        "/api/v1/events/metrics",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert res.status_code == 200
    metrics = res.json()
    assert "total_ingested" in metrics
    assert "by_source" in metrics
    assert "ingestion_rate_per_sec" in metrics
    assert metrics["total_ingested"] >= 1
