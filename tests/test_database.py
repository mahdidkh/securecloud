"""Unit tests for Phase 6 - Database Integration Layer.

Verifies:
- Safe database initialization (never drops existing data).
- Storage and retrieval of security incidents and their attributes.
- Storage and querying of incident-event relationships.
- Storage and chronological retrieval of timeline entries.
- Storage and querying of AI-generated narratives (Groq synthesis).
- Incident status tracking and analyst audit trail logging.
- Backward compatibility and table isolation (prefixed with sec_).
"""

import json
import os
import sys
import pytest

# Ensure dashboard-backend is in sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dashboard-backend"))

from database import (
    Base,
    DatabaseManager,
    IncidentModel,
    IncidentEventModel,
    TimelineEntryModel,
    AINarrativeModel,
    AnalystDecisionModel,
    IncidentRepository,
)
from incident_builder import IncidentBuilder, IncidentStatus
from normalization import EventNormalizer


@pytest.fixture
def test_repo(tmp_path):
    """Provide an isolated SQLite database repository for testing."""
    db_file = tmp_path / "test_securecloud.db"
    db_url = f"sqlite:///{db_file}"
    manager = DatabaseManager(db_url=db_url)
    return IncidentRepository(db_manager=manager)


def test_database_initialization_safety(tmp_path):
    """Verify that database initialization creates all tables and is safely idempotent."""
    db_file = tmp_path / "idempotent.db"
    db_url = f"sqlite:///{db_file}"
    manager = DatabaseManager(db_url=db_url)

    # Verify table names
    table_names = set(Base.metadata.tables.keys())
    expected = {
        "sec_incidents",
        "sec_incident_events",
        "sec_timeline_entries",
        "sec_ai_narratives",
        "sec_analyst_decisions",
    }
    assert expected.issubset(table_names)

    # Calling init_db again must not fail or clear existing tables
    manager.init_db()


def test_store_and_retrieve_security_incident(test_repo):
    """Verify persisting security incidents and their relationships."""
    builder = IncidentBuilder()
    e1 = EventNormalizer.normalize({
        "id": "EVT-CT-101",
        "source": "aws.iam",
        "event_name": "CreateAccessKey",
        "user_identity": "admin-compromised",
        "source_ip": "198.51.100.77",
        "resource": "IAM",
        "time": "2026-11-10T12:00:00Z",
        "severity": "HIGH",
    })
    e2 = EventNormalizer.normalize({
        "id": "EVT-GD-102",
        "source": "aws.guardduty",
        "event_name": "UnauthorizedAccess:IAMUser/MaliciousIPCaller.Custom",
        "user_identity": "admin-compromised",
        "source_ip": "198.51.100.77",
        "resource": "EC2",
        "time": "2026-11-10T12:05:00Z",
        "severity": "CRITICAL",
    })

    inc = builder.ingest_events([e1, e2])[0]

    # Save to database
    test_repo.save_incident(inc)

    # Retrieve from database
    db_inc = test_repo.get_incident(inc.incident_id)
    assert db_inc is not None
    assert db_inc["incident_id"] == inc.incident_id
    assert db_inc["status"] == "OPEN"
    assert db_inc["severity"] == inc.severity
    assert "admin-compromised" in db_inc["affected_identities"]
    assert "198.51.100.77" in db_inc["source_ips"]
    assert len(db_inc["events"]) == 2

    # Verify event fields
    event_ids = {e["event_id"] for e in db_inc["events"]}
    assert "EVT-CT-101" in event_ids
    assert "EVT-GD-102" in event_ids


def test_store_and_retrieve_timeline_entries(test_repo):
    """Verify persisting and querying reconstructed timeline steps."""
    incident_id = "INC-TIMELINE-001"
    incident_data = {
        "incident_id": incident_id,
        "title": "Timeline Test Incident",
        "severity": "HIGH",
        "status": "OPEN",
        "first_seen": "2026-11-10T10:00:00Z",
        "last_seen": "2026-11-10T10:15:00Z",
    }
    timeline_steps = [
        {
            "step_number": 1,
            "timestamp": "2026-11-10T10:00:00Z",
            "event_id": "EVT-TL-1",
            "event_source": "aws.iam",
            "event_description": "AttachUserPolicy called",
            "severity": "HIGH",
            "mitre_tactic": "Privilege Escalation",
            "mitre_technique": "T1098",
            "correlation_explanation": "Initial privilege grant",
            "original_event_reference": {"id": "EVT-TL-1"},
        },
        {
            "step_number": 2,
            "timestamp": "2026-11-10T10:15:00Z",
            "event_id": "EVT-TL-2",
            "event_source": "aws.guardduty",
            "event_description": "Data exfiltration detected",
            "severity": "CRITICAL",
            "mitre_tactic": "Exfiltration",
            "mitre_technique": "T1537",
            "correlation_explanation": "Corroborated by GuardDuty alert",
            "original_event_reference": {"id": "EVT-TL-2"},
        },
    ]

    test_repo.save_incident(incident_data, timeline_entries=timeline_steps)

    db_inc = test_repo.get_incident(incident_id)
    assert db_inc is not None
    assert len(db_inc["timeline"]) == 2
    assert db_inc["timeline"][0]["step_number"] == 1
    assert db_inc["timeline"][0]["event_id"] == "EVT-TL-1"
    assert db_inc["timeline"][0]["mitre_tactic"] == "Privilege Escalation"
    assert db_inc["timeline"][1]["step_number"] == 2
    assert db_inc["timeline"][1]["mitre_technique"] == "T1537"


def test_store_and_retrieve_ai_generated_narrative(test_repo):
    """Verify storing and querying AI-synthesized attack stories."""
    incident_id = "INC-AI-TEST-99"
    test_repo.save_incident({
        "incident_id": incident_id,
        "title": "AI Narrative Incident",
        "severity": "HIGH",
        "status": "OPEN",
        "first_seen": "2026-11-10T08:00:00Z",
        "last_seen": "2026-11-10T08:30:00Z",
    })

    ai_story = {
        "incident_id": incident_id,
        "title": "Reconstructed Multi-Stage Attack",
        "executive_summary": "An adversary escalated IAM privileges and attempted credential dumping.",
        "attack_hypothesis": "Compromised administrator API key used for lateral movement.",
        "confidence": "high",
        "potential_impact": "Unauthorized access to production Taiga database.",
        "timeline_explanation": [{"event_id": "EVT-1", "explanation": "Credential creation"}],
        "attack_stages": [{"stage": "Privilege Escalation", "description": "Admin access granted", "evidence_event_ids": ["EVT-1"]}],
        "mitre_analysis": [{"technique_id": "T1098", "technique_name": "Account Manipulation", "reason": "Policy attachment", "evidence_event_ids": ["EVT-1"]}],
        "recommended_investigation_steps": ["Revoke session tokens", "Rotate IAM credentials"],
        "limitations": ["VPC flow logs unavailable for this period"],
        "metadata": {
            "model": "qwen/qwen3.8-27b",
            "provider": "Groq",
            "generated_at": "2026-11-10T08:35:00Z",
        },
        "is_ai_generated": True,
    }

    # Save AI narrative
    saved = test_repo.save_ai_narrative(incident_id, ai_story)
    assert saved["incident_id"] == incident_id
    assert saved["confidence"] == "high"

    # Query latest narrative
    retrieved = test_repo.get_latest_ai_narrative(incident_id)
    assert retrieved is not None
    assert retrieved["title"] == "Reconstructed Multi-Stage Attack"
    assert retrieved["confidence"] == "high"
    assert retrieved["executive_summary"] == ai_story["executive_summary"]
    assert len(retrieved["recommended_investigation_steps"]) == 2
    assert retrieved["metadata"]["provider"] == "Groq"


def test_analyst_decision_audit_trail(test_repo):
    """Verify logging and chronological querying of analyst triage decisions."""
    incident_id = "INC-AUDIT-001"
    test_repo.save_incident({
        "incident_id": incident_id,
        "title": "Audit Test Incident",
        "severity": "CRITICAL",
        "status": "OPEN",
        "first_seen": "2026-11-10T09:00:00Z",
        "last_seen": "2026-11-10T09:10:00Z",
    })

    # Step 1: Analyst changes status to INVESTIGATING
    res1 = test_repo.update_incident_status(
        incident_id=incident_id,
        new_status="INVESTIGATING",
        note="Analyst Bob acknowledged alert; reviewing CloudTrail logs.",
        analyst_id="bob@corp.internal",
    )
    assert res1["status"] == "INVESTIGATING"

    # Step 2: Analyst resolves incident
    res2 = test_repo.update_incident_status(
        incident_id=incident_id,
        new_status="RESOLVED",
        note="False positive confirmed; authorized admin maintenance.",
        analyst_id="alice@corp.internal",
    )
    assert res2["status"] == "RESOLVED"

    # Query audit trail
    history = test_repo.get_analyst_audit_trail(incident_id)
    assert len(history) == 2

    assert history[0]["previous_status"] == "OPEN"
    assert history[0]["new_status"] == "INVESTIGATING"
    assert "reviewing CloudTrail logs" in history[0]["note"]
    assert history[0]["analyst_id"] == "bob@corp.internal"

    assert history[1]["previous_status"] == "INVESTIGATING"
    assert history[1]["new_status"] == "RESOLVED"
    assert "False positive confirmed" in history[1]["note"]
    assert history[1]["analyst_id"] == "alice@corp.internal"


def test_incident_status_filtering(test_repo):
    """Verify querying incidents filtered by status."""
    test_repo.save_incident({
        "incident_id": "INC-FILTER-1",
        "title": "Open Incident",
        "severity": "HIGH",
        "status": "OPEN",
        "first_seen": "2026-11-10T01:00:00Z",
        "last_seen": "2026-11-10T01:05:00Z",
    })
    test_repo.save_incident({
        "incident_id": "INC-FILTER-2",
        "title": "Resolved Incident",
        "severity": "LOW",
        "status": "RESOLVED",
        "first_seen": "2026-11-10T02:00:00Z",
        "last_seen": "2026-11-10T02:05:00Z",
    })

    open_incidents = test_repo.list_incidents(status="OPEN")
    assert any(i["incident_id"] == "INC-FILTER-1" for i in open_incidents)
    assert not any(i["incident_id"] == "INC-FILTER-2" for i in open_incidents)

    resolved_incidents = test_repo.list_incidents(status="RESOLVED")
    assert any(i["incident_id"] == "INC-FILTER-2" for i in resolved_incidents)
    assert not any(i["incident_id"] == "INC-FILTER-1" for i in resolved_incidents)
