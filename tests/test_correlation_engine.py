"""Unit tests for Phase 2 - Attack Correlation Engine."""

import os
import sys
from datetime import datetime, timezone
import pytest

# Ensure dashboard-backend is in sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dashboard-backend"))

from correlation_engine import (
    AttackCorrelationEngine,
    CorrelatedIncident,
    EventRelationship,
    RelationshipType,
)
from normalization import EventNormalizer, EventSeverity, NormalizedSecurityEvent


def test_correlate_same_identity_attack_sequence():
    """Test correlation of an identity receiving admin permissions,

    then performing discovery and persistence within the window.
    """
    engine = AttackCorrelationEngine(max_window_gap_minutes=60)

    # Event 1: Admin policy attached to user-compromised
    e1 = EventNormalizer.normalize({
        "id": "EVT-1",
        "source": "aws.iam",
        "event_name": "AttachUserPolicy",
        "user_identity": "attacker-session",
        "source_ip": "198.51.100.50",
        "resource": "arn:aws:iam::aws:policy/AdministratorAccess",
        "time": "2026-11-10T10:00:00Z",
    })

    # Event 2: Same identity performs unusual discovery API 10 mins later
    e2 = EventNormalizer.normalize({
        "id": "EVT-2",
        "source": "aws.ec2",
        "event_name": "DescribeInstances",
        "user_identity": "attacker-session",
        "source_ip": "198.51.100.50",
        "resource": "EC2",
        "time": "2026-11-10T10:10:00Z",
    })

    # Event 3: Same identity creates access key 5 mins later
    e3 = EventNormalizer.normalize({
        "id": "EVT-3",
        "source": "aws.iam",
        "event_name": "CreateAccessKey",
        "user_identity": "attacker-session",
        "source_ip": "198.51.100.50",
        "resource": "IAM",
        "time": "2026-11-10T10:15:00Z",
    })

    incidents = engine.ingest_events([e1, e2, e3])

    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.event_count == 3
    assert "attacker-session" in inc.identities
    assert "198.51.100.50" in inc.source_ips
    assert "Privilege Escalation" in inc.mitre_tactics
    assert "Discovery" in inc.mitre_tactics
    assert "Persistence" in inc.mitre_tactics
    assert inc.confidence > 0.65

    # Verify relationships recorded with reasons
    assert len(inc.relationships) >= 2
    rel_types = {r.relationship_type for r in inc.relationships}
    assert RelationshipType.SAME_IDENTITY in rel_types
    assert RelationshipType.CAUSAL_SEQUENCE in rel_types
    assert any("attacker-session" in r.reason for r in inc.relationships)


def test_no_correlation_on_timestamp_alone():
    """CRITICAL TEST: Two unrelated events occurring at the exact same minute

    with different identities, IPs, and resources MUST NOT be grouped together.
    """
    engine = AttackCorrelationEngine(max_window_gap_minutes=60)

    # Event A: Legitimate Alice in us-east-1
    e_alice = EventNormalizer.normalize({
        "id": "EVT-ALICE",
        "source": "aws.ec2",
        "event_name": "CreateTags",
        "user_identity": "alice-dev",
        "source_ip": "10.0.1.5",
        "resource": "vol-123",
        "time": "2026-11-10T11:00:00Z",
    })

    # Event B: Bob in eu-west-1 modifying Route53
    e_bob = EventNormalizer.normalize({
        "id": "EVT-BOB",
        "source": "aws.route53",
        "event_name": "ChangeResourceRecordSets",
        "user_identity": "bob-ops",
        "source_ip": "192.168.10.20",
        "resource": "hostedzone-xyz",
        "time": "2026-11-10T11:00:05Z",  # 5 seconds later
    })

    incidents = engine.ingest_events([e_alice, e_bob])

    # Neither event is an alert, nor do they share entities -> 0 incidents
    assert len(incidents) == 0


def test_multiple_concurrent_incidents():
    """Verify that independent attacks on distinct assets or identities

    produce separate concurrent incidents without cross-contamination.
    """
    engine = AttackCorrelationEngine(max_window_gap_minutes=60)

    # Campaign 1: Attacker 1 targeting IAM
    c1_e1 = EventNormalizer.normalize({
        "id": "C1-1",
        "source": "aws.iam",
        "event_name": "AttachUserPolicy",
        "user_identity": "actor-red",
        "source_ip": "198.51.100.1",
        "time": "2026-11-10T12:00:00Z",
    })
    c1_e2 = EventNormalizer.normalize({
        "id": "C1-2",
        "source": "aws.iam",
        "event_name": "CreateAccessKey",
        "user_identity": "actor-red",
        "source_ip": "198.51.100.1",
        "time": "2026-11-10T12:08:00Z",
    })

    # Campaign 2: Attacker 2 brute-forcing EC2 from another IP
    c2_e1 = EventNormalizer.normalize({
        "id": "C2-1",
        "source": "aws.guardduty",
        "event_name": "UnauthorizedAccess:EC2/SSHBruteForce",
        "user_identity": "unknown",
        "source_ip": "203.0.113.99",
        "resource": "i-taiga-backend",
        "severity": 8.0,
        "time": "2026-11-10T12:05:00Z",
    })
    c2_e2 = EventNormalizer.normalize({
        "id": "C2-2",
        "source": "aws.guardduty",
        "event_name": "Backdoor:EC2/C&CActivity.B!DNS",
        "user_identity": "unknown",
        "source_ip": "203.0.113.99",
        "resource": "i-taiga-backend",
        "severity": 9.0,
        "time": "2026-11-10T12:20:00Z",
    })

    incidents = engine.ingest_events([c1_e1, c2_e1, c1_e2, c2_e2])

    assert len(incidents) == 2

    inc_identities = {inc.identities[0] for inc in incidents if inc.identities}
    assert "actor-red" in inc_identities

    inc_resources = {res for inc in incidents for res in inc.resources}
    assert "i-taiga-backend" in inc_resources


def test_guardduty_and_ml_anomaly_corroboration():
    """Verify that GuardDuty findings and ML anomaly detection correlate

    with matching infrastructure events and boost confidence.
    """
    engine = AttackCorrelationEngine(max_window_gap_minutes=60)

    # Suspicious security group modification
    e_sg = EventNormalizer.normalize({
        "id": "EVT-SG",
        "source": "aws.ec2",
        "event_name": "AuthorizeSecurityGroupIngress",
        "user_identity": "infiltrator",
        "source_ip": "198.51.100.99",
        "resource": "sg-taiga-dmz",
        "severity": "HIGH",
        "time": "2026-11-10T14:00:00Z",
    })

    # GuardDuty finding on the asset from the same source IP
    e_gd = EventNormalizer.normalize({
        "id": "EVT-GD",
        "source": "aws.guardduty",
        "event_name": "UnauthorizedAccess:EC2/SSHBruteForce",
        "user_identity": "infiltrator",
        "source_ip": "198.51.100.99",
        "resource": "sg-taiga-dmz",
        "severity": 8.5,
        "time": "2026-11-10T14:12:00Z",
    })

    # ML service detects behavioral anomaly during the burst
    e_ml = EventNormalizer.normalize({
        "id": "EVT-ML",
        "source": "ml.anomaly",
        "window_start": "2026-11-10T14:15:00Z",
        "risk": 0.88,
        "anomaly_score": 0.76,
        "reasons": ["model: unusual combination of events", "rule: high-severity finding"],
        "severity": "CRITICAL",
    })

    incidents = engine.ingest_events([e_sg, e_gd, e_ml])

    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.event_count == 3
    assert inc.severity == "CRITICAL"
    assert inc.confidence >= 0.70

    rel_types = {r.relationship_type for r in inc.relationships}
    assert RelationshipType.GUARDDUTY_CORROBORATION in rel_types
    assert RelationshipType.ML_ANOMALY_OVERLAP in rel_types


def test_late_arriving_event():
    """Verify that an event arriving out-of-order is correctly inserted

    chronologically and updates the attack chain.
    """
    engine = AttackCorrelationEngine(max_window_gap_minutes=60)

    # Event 2 arrived first: Discovery at 10:20
    e2 = EventNormalizer.normalize({
        "id": "EVT-LATE-2",
        "source": "aws.ec2",
        "event_name": "DescribeInstances",
        "user_identity": "sneaky-actor",
        "source_ip": "203.0.113.10",
        "time": "2026-11-10T10:20:00Z",
        "severity": "HIGH",
    })
    engine.ingest_event(e2)

    # Event 1 arrived late: Initial privilege escalation at 10:05
    e1_late = EventNormalizer.normalize({
        "id": "EVT-LATE-1",
        "source": "aws.iam",
        "event_name": "AttachUserPolicy",
        "user_identity": "sneaky-actor",
        "source_ip": "203.0.113.10",
        "time": "2026-11-10T10:05:00Z",
        "severity": "HIGH",
    })
    inc = engine.ingest_event(e1_late)

    assert inc is not None
    # Events must be chronologically ordered (e1 before e2)
    assert inc.events[0].event_id == "EVT-LATE-1"
    assert inc.events[1].event_id == "EVT-LATE-2"
    assert inc.created_at == "2026-11-10T10:05:00Z"
    assert inc.updated_at == "2026-11-10T10:20:00Z"
