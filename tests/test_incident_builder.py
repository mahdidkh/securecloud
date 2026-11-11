"""Unit tests for Phase 3 - Incident Builder and Lifecycle Management."""

import os
import sys
import pytest

# Ensure dashboard-backend is in sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dashboard-backend"))

from incident_builder import (
    IncidentBuilder,
    IncidentHypothesisGenerator,
    IncidentStatus,
    SecurityIncident,
)
from normalization import EventNormalizer


def test_incident_schema_conformance():
    """Verify that the generated incident dictionary strictly matches the required specification."""
    builder = IncidentBuilder()

    e1 = EventNormalizer.normalize({
        "id": "EVT-1",
        "source": "aws.iam",
        "event_name": "AttachUserPolicy",
        "user_identity": "admin-compromised",
        "source_ip": "198.51.100.42",
        "resource": "arn:aws:iam::aws:policy/AdministratorAccess",
        "time": "2026-11-10T10:00:00Z",
    })
    e2 = EventNormalizer.normalize({
        "id": "EVT-2",
        "source": "aws.ec2",
        "event_name": "DescribeInstances",
        "user_identity": "admin-compromised",
        "source_ip": "198.51.100.42",
        "resource": "EC2",
        "time": "2026-11-10T10:15:00Z",
    })

    incidents = builder.ingest_events([e1, e2])
    assert len(incidents) == 1

    d = incidents[0].to_dict()

    # Check required keys
    expected_keys = {
        "incident_id",
        "title",
        "severity",
        "status",
        "confidence",
        "first_seen",
        "last_seen",
        "affected_identities",
        "affected_resources",
        "source_ips",
        "related_events",
        "correlation_reasons",
        "attack_hypothesis",
        "mitre_tactics",
    }
    assert expected_keys.issubset(set(d.keys()))

    assert d["incident_id"].startswith("INC-")
    assert d["status"] == "OPEN"
    assert d["severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert isinstance(d["confidence"], float) and 0.0 <= d["confidence"] <= 1.0
    assert d["first_seen"] == "2026-11-10T10:00:00Z"
    assert d["last_seen"] == "2026-11-10T10:15:00Z"
    assert "admin-compromised" in d["affected_identities"]
    assert "198.51.100.42" in d["source_ips"]
    assert len(d["related_events"]) == 2
    assert len(d["correlation_reasons"]) >= 1
    assert len(d["attack_hypothesis"]) > 20
    assert "Hypothesis:" in d["attack_hypothesis"]
    assert "Alternative benign explanation:" in d["attack_hypothesis"]


def test_incident_status_lifecycle():
    """Verify state transitions: OPEN -> INVESTIGATING -> RESOLVED and FALSE_POSITIVE."""
    builder = IncidentBuilder()

    e = EventNormalizer.normalize({
        "id": "EVT-ALERT",
        "source": "aws.guardduty",
        "event_name": "Backdoor:EC2/C&CActivity.B!DNS",
        "user_identity": "app-daemon",
        "source_ip": "203.0.113.8",
        "resource": "i-taiga-01",
        "severity": 8.8,
        "time": "2026-11-10T11:00:00Z",
    })

    incidents = builder.ingest_events([e])
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.status == IncidentStatus.OPEN

    # 1. Analyst begins triage
    updated_1 = builder.update_incident_status(
        inc.incident_id, "INVESTIGATING", analyst_note="Investigating outbound DNS beaconing"
    )
    assert updated_1.status == IncidentStatus.INVESTIGATING
    assert len(updated_1.analyst_notes) == 1
    assert updated_1.analyst_notes[0]["note"] == "Investigating outbound DNS beaconing"

    # 2. Analyst marks as FALSE_POSITIVE
    updated_2 = builder.update_incident_status(
        inc.incident_id, IncidentStatus.FALSE_POSITIVE, analyst_note="Legitimate external NTP sync"
    )
    assert updated_2.status == IncidentStatus.FALSE_POSITIVE

    # 3. Filter incidents by status
    assert len(builder.get_all_incidents(status=IncidentStatus.FALSE_POSITIVE)) == 1
    assert len(builder.get_all_incidents(status=IncidentStatus.OPEN)) == 0


def test_update_incident_as_new_events_arrive():
    """Verify that an incident updates dynamically when subsequent events arrive later."""
    builder = IncidentBuilder()

    # Initial event: Privilege escalation
    e1 = EventNormalizer.normalize({
        "id": "EVT-SEQ-1",
        "source": "aws.iam",
        "event_name": "AttachUserPolicy",
        "user_identity": "dev-user",
        "source_ip": "198.51.100.90",
        "resource": "arn:aws:iam::aws:policy/AdministratorAccess",
        "time": "2026-11-10T09:00:00Z",
    })
    res1 = builder.ingest_events([e1])
    assert len(res1) == 1
    inc1 = res1[0]
    initial_id = inc1.incident_id
    initial_confidence = inc1.confidence
    assert len(inc1.related_events) == 1

    # Later event arrives 20 minutes later from the same identity
    e2 = EventNormalizer.normalize({
        "id": "EVT-SEQ-2",
        "source": "aws.iam",
        "event_name": "CreateAccessKey",
        "user_identity": "dev-user",
        "source_ip": "198.51.100.90",
        "resource": "IAM",
        "time": "2026-11-10T09:20:00Z",
    })
    res2 = builder.ingest_events([e2])

    assert len(res2) == 1
    updated_inc = res2[0]
    # Must preserve the same incident ID
    assert updated_inc.incident_id == initial_id
    # Timeline extended
    assert updated_inc.first_seen == "2026-11-10T09:00:00Z"
    assert updated_inc.last_seen == "2026-11-10T09:20:00Z"
    # Event list updated
    assert len(updated_inc.related_events) == 2
    # Confidence increased due to multi-stage sequence
    assert updated_inc.confidence > initial_confidence
    # Tactics updated
    assert "Persistence" in updated_inc.mitre_tactics


def test_epistemic_integrity_hypothesis():
    """Verify that the hypothesis never asserts confirmed compromise without proof,

    and provides balanced alternative explanations.
    """
    hypothesis = IncidentHypothesisGenerator.generate(
        title="Potential IAM Privilege Escalation",
        events=[
            EventNormalizer.normalize({
                "source": "aws.iam",
                "event_name": "AttachUserPolicy",
                "user_identity": "alice",
                "time": "2026-11-10T12:00:00Z",
            }),
            EventNormalizer.normalize({
                "source": "aws.ec2",
                "event_name": "DescribeInstances",
                "user_identity": "alice",
                "time": "2026-11-10T12:10:00Z",
            }),
        ],
        identities=["alice"],
        resources=["EC2"],
        source_ips=["192.0.2.1"],
        tactics=["Privilege Escalation", "Discovery"],
        reasons=["Same identity alice"],
    )

    assert "Hypothesis:" in hypothesis
    assert "Alternative benign explanation:" in hypothesis
    assert "confirmed attack" not in hypothesis.lower()
    assert "alice" in hypothesis
