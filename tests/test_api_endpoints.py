"""Unit and Integration Tests for RESTful Security Operations APIs (/api/incidents).

Validates:
- Authentication enforcement (401 on missing or invalid API keys / Bearer tokens)
- Role-based authorization (403 on viewer attempting status changes or analysis)
- Input validation (422 on invalid status, negative pagination limits, etc.)
- Pagination envelope and filtering (limit, offset, status, severity)
- Chronological timeline querying
- Investigation story synthesis
- Analyst status workflow with audit trail logging
- Triggering correlation analysis via POST /api/incidents/analyze
"""

import json
import os
import sys
import pytest
from fastapi.testclient import TestClient

# Ensure dashboard-backend is in sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dashboard-backend"))

from app import app, _builder, _repo
from database import DatabaseManager, IncidentRepository
from incident_builder import IncidentBuilder, IncidentStatus
from normalization import EventNormalizer


ADMIN_HEADERS = {"X-API-Key": "sec-admin-key-2026"}
ANALYST_HEADERS = {"Authorization": "Bearer sec-analyst-key-2026"}
VIEWER_HEADERS = {"X-API-Key": "sec-viewer-key-2026"}
INVALID_HEADERS = {"X-API-Key": "invalid-key-xyz"}


@pytest.fixture(autouse=True)
def setup_test_incidents(tmp_path):
    """Seed test incidents in memory and database before tests."""
    db_file = tmp_path / "test_api.db"
    manager = DatabaseManager(db_url=f"sqlite:///{db_file}")
    repo = IncidentRepository(db_manager=manager)

    # Ingest 2 sample incidents
    builder = IncidentBuilder()
    e1 = EventNormalizer.normalize({
        "id": "EVT-AUTH-001",
        "source": "aws.iam",
        "event_name": "AttachUserPolicy",
        "user_identity": "compromised-admin",
        "source_ip": "198.51.100.23",
        "resource": "arn:aws:iam::aws:policy/AdministratorAccess",
        "time": "2026-11-10T10:00:00Z",
        "severity": "HIGH",
    })
    e2 = EventNormalizer.normalize({
        "id": "EVT-AUTH-002",
        "source": "aws.guardduty",
        "event_name": "UnauthorizedAccess:EC2/SSHBruteForce",
        "user_identity": "compromised-admin",
        "source_ip": "198.51.100.23",
        "resource": "i-taiga-server",
        "time": "2026-11-10T10:05:00Z",
        "severity": "CRITICAL",
    })
    e3 = EventNormalizer.normalize({
        "id": "EVT-AUTH-003",
        "source": "aws.ec2",
        "event_name": "AuthorizeSecurityGroupIngress",
        "user_identity": "dev-user",
        "source_ip": "203.0.113.15",
        "resource": "sg-taiga",
        "time": "2026-11-10T11:00:00Z",
        "severity": "MEDIUM",
    })
    e4 = EventNormalizer.normalize({
        "id": "EVT-AUTH-004",
        "source": "aws.guardduty",
        "event_name": "Recon:EC2/PortProbeUnprotectedPort",
        "user_identity": "dev-user",
        "source_ip": "203.0.113.15",
        "resource": "sg-taiga",
        "time": "2026-11-10T11:05:00Z",
        "severity": "HIGH",
    })

    inc1 = builder.ingest_events([e1, e2])[0]
    inc2 = builder.ingest_events([e3, e4])[0]

    repo.save_incident(inc1, timeline_entries=[
        {
            "step_number": 1,
            "timestamp": "2026-11-10T10:00:00Z",
            "event_id": "EVT-AUTH-001",
            "event_source": "aws.iam",
            "event_description": "AttachUserPolicy",
            "severity": "HIGH",
            "mitre_tactic": "Privilege Escalation",
            "mitre_technique": "T1098",
            "correlation_explanation": "Admin privilege attached",
            "original_event_reference": {"id": "EVT-AUTH-001"},
        },
        {
            "step_number": 2,
            "timestamp": "2026-11-10T10:05:00Z",
            "event_id": "EVT-AUTH-002",
            "event_source": "aws.guardduty",
            "event_description": "SSH Brute Force",
            "severity": "CRITICAL",
            "mitre_tactic": "Credential Access",
            "mitre_technique": "T1110",
            "correlation_explanation": "Corroborated by GuardDuty",
            "original_event_reference": {"id": "EVT-AUTH-002"},
        },
    ])
    repo.save_incident(inc2)

    # Patch global app references for duration of test
    import app as app_module
    app_module._builder = builder
    app_module._repo = repo

    yield client


@pytest.fixture
def client():
    return TestClient(app)


# -------------------------------------------------------------
# 1. Authentication & Authorization Tests
# -------------------------------------------------------------

def test_api_unauthenticated_request_rejected(client):
    """GET /api/incidents must reject requests missing auth credentials with 401."""
    res = client.get("/api/incidents")
    assert res.status_code == 401
    assert "Authentication required" in res.json()["detail"]


def test_api_invalid_credentials_rejected(client):
    """Requests with invalid API keys must return 401."""
    res = client.get("/api/incidents", headers=INVALID_HEADERS)
    assert res.status_code == 401
    assert "Invalid or expired API key" in res.json()["detail"]


def test_api_authorization_viewer_denied_status_update(client):
    """Viewer role must receive 403 Forbidden when attempting status changes."""
    incidents = client.get("/api/incidents", headers=VIEWER_HEADERS).json()["items"]
    assert len(incidents) >= 1
    inc_id = incidents[0]["incident_id"]

    res = client.post(
        f"/api/incidents/{inc_id}/status",
        headers=VIEWER_HEADERS,
        json={"status": "INVESTIGATING", "note": "Viewer attempt"},
    )
    assert res.status_code == 403
    assert "lacks permission" in res.json()["detail"]


def test_api_authorization_viewer_denied_analyze(client):
    """Viewer role must receive 403 Forbidden when attempting to trigger analysis."""
    res = client.post("/api/incidents/analyze", headers=VIEWER_HEADERS, json={})
    assert res.status_code == 403
    assert "lacks permission" in res.json()["detail"]


# -------------------------------------------------------------
# 2. GET /api/incidents (Pagination & Filtering)
# -------------------------------------------------------------

def test_api_list_incidents_paginated_envelope(client):
    """GET /api/incidents must return structured pagination envelope."""
    res = client.get("/api/incidents?limit=1&offset=0", headers=ANALYST_HEADERS)
    assert res.status_code == 200
    data = res.json()
    assert "items" in data
    assert "total" in data
    assert "limit" in data
    assert "offset" in data
    assert "has_more" in data
    assert data["limit"] == 1
    assert data["offset"] == 0
    assert len(data["items"]) == 1
    assert data["total"] >= 2
    assert data["has_more"] is True


def test_api_list_incidents_status_filter(client):
    """GET /api/incidents with status filter returns matching incidents."""
    res = client.get("/api/incidents?status=OPEN", headers=ANALYST_HEADERS)
    assert res.status_code == 200
    items = res.json()["items"]
    assert all(i["status"] == "OPEN" for i in items)


def test_api_list_incidents_validation_error(client):
    """Invalid query parameter (e.g. negative limit or limit > 100) returns 422."""
    res = client.get("/api/incidents?limit=500", headers=ADMIN_HEADERS)
    assert res.status_code == 422


# -------------------------------------------------------------
# 3. GET /api/incidents/{incident_id}
# -------------------------------------------------------------

def test_api_get_incident_details(client):
    """GET /api/incidents/{id} returns full incident details."""
    incidents = client.get("/api/incidents", headers=ADMIN_HEADERS).json()["items"]
    inc_id = incidents[0]["incident_id"]

    res = client.get(f"/api/incidents/{inc_id}", headers=ADMIN_HEADERS)
    assert res.status_code == 200
    data = res.json()
    assert data["incident_id"] == inc_id
    assert "affected_identities" in data
    assert "source_ips" in data


def test_api_get_incident_not_found(client):
    """GET /api/incidents/unknown-id returns 404."""
    res = client.get("/api/incidents/INC-NONEXISTENT", headers=ADMIN_HEADERS)
    assert res.status_code == 404
    assert "not found" in res.json()["detail"]


# -------------------------------------------------------------
# 4. GET /api/incidents/{incident_id}/timeline
# -------------------------------------------------------------

def test_api_get_incident_timeline(client):
    """GET /api/incidents/{id}/timeline returns chronological timeline steps."""
    incidents = client.get("/api/incidents", headers=ANALYST_HEADERS).json()["items"]
    # Look for incident with timeline steps
    inc_id = next(i["incident_id"] for i in incidents if i.get("affected_identities") and "compromised-admin" in i["affected_identities"])

    res = client.get(f"/api/incidents/{inc_id}/timeline", headers=ANALYST_HEADERS)
    assert res.status_code == 200
    data = res.json()
    assert data["incident_id"] == inc_id
    assert "timeline" in data
    assert len(data["timeline"]) >= 2
    assert data["timeline"][0]["step_number"] == 1
    assert data["timeline"][0]["event_source"] in {"CloudTrail", "aws.iam"}


# -------------------------------------------------------------
# 5. GET /api/incidents/{incident_id}/story
# -------------------------------------------------------------

def test_api_get_incident_story(client):
    """GET /api/incidents/{id}/story returns answers to 7 core questions."""
    incidents = client.get("/api/incidents", headers=VIEWER_HEADERS).json()["items"]
    inc_id = incidents[0]["incident_id"]

    res = client.get(f"/api/incidents/{inc_id}/story", headers=VIEWER_HEADERS)
    assert res.status_code == 200
    data = res.json()
    assert "investigation_questions" in data
    assert "what_happened" in data["investigation_questions"]
    assert "when_did_it_happen" in data["investigation_questions"]
    assert "what_should_analyst_investigate" in data["investigation_questions"]


# -------------------------------------------------------------
# 6. POST /api/incidents/{incident_id}/status
# -------------------------------------------------------------

def test_api_update_incident_status_success(client):
    """Analyst role successfully updates status with audit logging."""
    incidents = client.get("/api/incidents", headers=ANALYST_HEADERS).json()["items"]
    inc_id = incidents[0]["incident_id"]

    res = client.post(
        f"/api/incidents/{inc_id}/status",
        headers=ANALYST_HEADERS,
        json={"status": "INVESTIGATING", "note": "Beginning forensic triage on CloudTrail logs."},
    )
    assert res.status_code == 200
    assert res.json()["status"] == "INVESTIGATING"

    # Verify audit trail contains decision
    trail_res = client.get(f"/dashboard-api/incidents/{inc_id}/audit-trail")
    assert trail_res.status_code == 200
    trail = trail_res.json()
    assert len(trail) >= 1
    assert trail[0]["new_status"] == "INVESTIGATING"
    assert "forensic triage" in trail[0]["note"]


def test_api_update_incident_status_invalid_value(client):
    """Invalid status value raises 422 Unprocessable Entity."""
    incidents = client.get("/api/incidents", headers=ADMIN_HEADERS).json()["items"]
    inc_id = incidents[0]["incident_id"]

    res = client.post(
        f"/api/incidents/{inc_id}/status",
        headers=ADMIN_HEADERS,
        json={"status": "COMPLETELY_BOGUS_STATUS"},
    )
    assert res.status_code == 422


# -------------------------------------------------------------
# 7. POST /api/incidents/analyze
# -------------------------------------------------------------

def test_api_analyze_incidents(client):
    """POST /api/incidents/analyze triggers correlation analysis."""
    res = client.post("/api/incidents/analyze", headers=ANALYST_HEADERS, json={})
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "completed"
    assert "incidents_detected" in data
    assert data["analyzed_by"] == "analyst@securecloud.internal"
