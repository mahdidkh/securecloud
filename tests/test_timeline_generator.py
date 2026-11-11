"""Unit tests for Phase 4 - Attack Timeline Generator."""

import os
import sys
import pytest

# Ensure dashboard-backend is in sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dashboard-backend"))

from incident_builder import IncidentBuilder
from normalization import EventNormalizer
from timeline_generator import AttackTimeline, AttackTimelineGenerator, TimelineEntry


def test_chronological_attack_timeline_reconstruction():
    """Test generating a 4-step chronological attack timeline matching the user specification:

    10:01 - IAM policy modification.
    10:03 - Unusual API activity.
    10:05 - GuardDuty finding.
    10:07 - ML anomaly detected.
    """
    builder = IncidentBuilder()

    # 1. 10:01 - IAM policy modification
    e1 = EventNormalizer.normalize({
        "id": "EVT-CT-001",
        "source": "aws.iam",
        "event_name": "AttachUserPolicy",
        "user_identity": "compromised-admin",
        "source_ip": "198.51.100.23",
        "resource": "arn:aws:iam::aws:policy/AdministratorAccess",
        "time": "2026-11-10T10:01:00Z",
        "severity": "HIGH",
        "detail": {
            "requestID": "req-iam-9999",
            "eventName": "AttachUserPolicy",
        },
    })

    # 2. 10:03 - Unusual API activity (EC2 discovery by same identity)
    e2 = EventNormalizer.normalize({
        "id": "EVT-CT-002",
        "source": "aws.ec2",
        "event_name": "DescribeInstances",
        "user_identity": "compromised-admin",
        "source_ip": "198.51.100.23",
        "resource": "EC2",
        "time": "2026-11-10T10:03:00Z",
        "severity": "MEDIUM",
        "detail": {
            "requestID": "req-ec2-8888",
            "eventName": "DescribeInstances",
        },
    })

    # 3. 10:05 - GuardDuty finding
    e3 = EventNormalizer.normalize({
        "id": "EVT-GD-003",
        "source": "aws.guardduty",
        "type": "GuardDuty Finding",
        "event_name": "UnauthorizedAccess:EC2/SSHBruteForce",
        "user_identity": "compromised-admin",
        "source_ip": "198.51.100.23",
        "resource": "i-taiga-server",
        "severity": 8.5,
        "time": "2026-11-10T10:05:00Z",
        "detail": {
            "arn": "arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/find-1",
            "type": "UnauthorizedAccess:EC2/SSHBruteForce",
        },
    })

    # 4. 10:07 - ML anomaly detected
    e4 = EventNormalizer.normalize({
        "id": "EVT-ML-004",
        "source": "ml.anomaly",
        "window_start": "2026-11-10T10:07:00Z",
        "risk": 0.89,
        "anomaly_score": 0.74,
        "reasons": ["model: unusual combination of events", "rule: high-severity finding (>= 7)"],
        "severity": "CRITICAL",
    })

    incidents = builder.ingest_events([e1, e2, e3, e4])
    assert len(incidents) == 1
    inc = incidents[0]

    timeline = AttackTimelineGenerator.generate_timeline(inc)

    assert timeline.incident_id == inc.incident_id
    assert len(timeline.entries) == 4
    assert timeline.duration_minutes == 6.0  # 10:01 to 10:07 = 6 minutes

    # Step 1: 10:01
    entry1 = timeline.entries[0]
    assert entry1.step_number == 1
    assert entry1.timestamp == "2026-11-10T10:01:00Z"
    assert entry1.time_display == "10:01 UTC"
    assert entry1.event_source == "CloudTrail"
    assert entry1.severity == "HIGH"
    assert "AttachUserPolicy" in entry1.event_description
    assert entry1.original_event_reference["event_id"] == "EVT-CT-001"
    assert entry1.original_event_reference["aws_request_id"] == "req-iam-9999"
    assert "Initial trigger" in entry1.correlation_explanation

    # Step 2: 10:03
    entry2 = timeline.entries[1]
    assert entry2.step_number == 2
    assert entry2.timestamp == "2026-11-10T10:03:00Z"
    assert entry2.time_display == "10:03 UTC"
    assert entry2.event_source == "CloudTrail"
    assert entry2.original_event_reference["event_id"] == "EVT-CT-002"
    assert "compromised-admin" in entry2.correlation_explanation or "Step" in entry2.correlation_explanation

    # Step 3: 10:05
    entry3 = timeline.entries[2]
    assert entry3.step_number == 3
    assert entry3.timestamp == "2026-11-10T10:05:00Z"
    assert entry3.time_display == "10:05 UTC"
    assert entry3.event_source == "GuardDuty"
    assert entry3.severity == "CRITICAL"
    assert entry3.original_event_reference["finding_arn"] == "arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/find-1"

    # Step 4: 10:07
    entry4 = timeline.entries[3]
    assert entry4.step_number == 4
    assert entry4.timestamp == "2026-11-10T10:07:00Z"
    assert entry4.time_display == "10:07 UTC"
    assert entry4.event_source == "MLService"
    assert entry4.severity == "CRITICAL"
    assert "ML anomaly" in entry4.correlation_explanation or "Behavioral" in entry4.correlation_explanation

    # Verify text rendering for analyst storyboard
    text_summary = timeline.render_summary_text()
    assert "10:01 UTC" in text_summary
    assert "10:03 UTC" in text_summary
    assert "10:05 UTC" in text_summary
    assert "10:07 UTC" in text_summary
    assert "Evidence Ref" in text_summary


def test_timeline_traceability_to_raw_evidence():
    """Verify that every timeline entry provides complete verifiable references back to original telemetry."""
    raw_ev = {
        "id": "raw-s3-uuid-42",
        "source": "aws.iam",
        "event_name": "CreateAccessKey",
        "user_identity": "actor-x",
        "source_ip": "198.51.100.99",
        "resource": "IAM",
        "time": "2026-11-10T12:00:00Z",
        "severity": "HIGH",
    }
    norm = EventNormalizer.normalize(raw_ev)
    timeline = AttackTimelineGenerator.generate_timeline({"incident_id": "INC-TEST", "title": "Test", "related_events": [norm]})

    assert len(timeline.entries) == 1
    ref = timeline.entries[0].original_event_reference
    assert ref["event_id"] == "raw-s3-uuid-42"
    assert ref["user_identity"] == "actor-x"
    assert ref["source_ip"] == "198.51.100.99"
    assert ref["source"] == "CloudTrail"
