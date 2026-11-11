"""Unit tests for Phase 1 - Security Event Normalization."""

import os
import sys
from datetime import datetime, timezone
import pytest

# Ensure dashboard-backend is in sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dashboard-backend"))

from normalization import EventNormalizer, EventSeverity, NormalizedSecurityEvent


def test_cloudtrail_normalization():
    """Test CloudTrail EventBridge event normalization."""
    raw_ct = {
        "version": "0",
        "id": "ct-evt-101",
        "detail-type": "AWS API Call via CloudTrail",
        "source": "aws.iam",
        "time": "2026-11-10T10:01:00Z",
        "region": "us-east-1",
        "detail": {
            "eventName": "AttachUserPolicy",
            "userIdentity": {
                "type": "IAMUser",
                "userName": "admin-operator",
                "arn": "arn:aws:iam::123456789012:user/admin-operator",
            },
            "sourceIPAddress": "198.51.100.23",
            "requestParameters": {
                "userName": "user-123",
                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
            },
        },
    }

    norm = EventNormalizer.normalize(raw_ct)

    assert norm.event_id == "ct-evt-101"
    assert norm.timestamp == "2026-11-10T10:01:00Z"
    assert norm.source == "CloudTrail"
    assert norm.event_name == "AttachUserPolicy"
    assert norm.user_identity == "admin-operator"
    assert norm.source_ip == "198.51.100.23"
    assert norm.resource == "arn:aws:iam::aws:policy/AdministratorAccess"
    assert norm.severity == "HIGH"
    assert "AttachUserPolicy" in norm.description
    assert norm.mitre_tactic == "Privilege Escalation"
    assert norm.raw == raw_ct

    # Verify serialization dictionary output
    d = norm.to_dict()
    assert d["event_id"] == "ct-evt-101"
    assert d["timestamp"] == "2026-11-10T10:01:00Z"
    assert d["source"] == "CloudTrail"
    assert d["severity"] == "HIGH"


def test_guardduty_normalization():
    """Test GuardDuty finding normalization with numeric severity and network action."""
    raw_gd = {
        "id": "gd-finding-777",
        "source": "aws.guardduty",
        "type": "GuardDuty Finding",
        "severity": 8.4,
        "time": "2026-11-10T10:15:30Z",
        "detail": {
            "type": "UnauthorizedAccess:EC2/SSHBruteForce",
            "severity": 8.4,
            "resource": {
                "resourceType": "Instance",
                "instanceDetails": {
                    "instanceId": "i-0987654321fedcba0",
                },
            },
            "service": {
                "action": {
                    "networkConnectionAction": {
                        "remoteIpDetails": {
                            "ipAddressV4": "203.0.113.88",
                        },
                    },
                },
            },
            "title": "SSH brute force detected",
            "description": "EC2 instance is undergoing SSH brute force attack",
        },
    }

    norm = EventNormalizer.normalize(raw_gd)

    assert norm.event_id == "gd-finding-777"
    assert norm.timestamp == "2026-11-10T10:15:30Z"
    assert norm.source == "GuardDuty"
    assert norm.event_name == "UnauthorizedAccess:EC2/SSHBruteForce"
    assert norm.resource == "i-0987654321fedcba0"
    assert norm.source_ip == "203.0.113.88"
    assert norm.severity == "HIGH"
    assert "brute force" in norm.description.lower()
    assert norm.raw == raw_gd


def test_ml_anomaly_normalization():
    """Test ML anomaly detection output normalization."""
    raw_ml = {
        "window_start": "2026-11-10T10:05:00+00:00",
        "anomaly_score": 0.742,
        "risk": 0.89,
        "is_anomaly": True,
        "reasons": ["model: unusual combination of events", "rule: high-severity finding (>= 7)"],
    }

    norm = EventNormalizer.normalize(raw_ml)

    assert norm.event_id.startswith("EVT-ML")
    assert norm.timestamp == "2026-11-10T10:05:00Z"
    assert norm.source == "MLService"
    assert norm.event_name == "BehavioralAnomaly"
    assert norm.severity == "CRITICAL"
    assert "unusual combination of events" in norm.description
    assert norm.raw == raw_ml


def test_timestamp_utc_normalization():
    """Test various timestamp formats normalize to standard ISO 8601 UTC with Z suffix."""
    # From datetime
    dt_naive = datetime(2026, 11, 10, 14, 30, 0)
    assert EventNormalizer.parse_timestamp_utc(dt_naive) == "2026-11-10T14:30:00Z"

    # From string with offset
    s_offset = "2026-11-10T15:30:00+01:00"
    assert EventNormalizer.parse_timestamp_utc(s_offset) == "2026-11-10T14:30:00Z"

    # From string with Z
    s_z = "2026-11-10T10:00:00Z"
    assert EventNormalizer.parse_timestamp_utc(s_z) == "2026-11-10T10:00:00Z"

    # From unix epoch seconds
    epoch = 1794304800  # valid timestamp in 2026
    res = EventNormalizer.parse_timestamp_utc(epoch)
    assert res.endswith("Z")

    # None or empty fallback
    assert EventNormalizer.parse_timestamp_utc(None).endswith("Z")
    assert EventNormalizer.parse_timestamp_utc("").endswith("Z")


def test_missing_fields_safe_handling():
    """Ensure normalizer handles incomplete or empty records without raising exceptions."""
    empty_record = {}
    norm = EventNormalizer.normalize(empty_record)

    assert norm.event_id.startswith("EVT-")
    assert norm.timestamp.endswith("Z")
    assert norm.source == "SecurityEvent"
    assert norm.user_identity == "unknown"
    assert norm.source_ip == "unknown"
    assert norm.resource == "unknown"
    assert norm.severity == "LOW"
    assert norm.raw == {}


def test_unique_event_id_retention():
    """Ensure explicit IDs are preserved and missing ones are generated."""
    # Explicit ID in raw
    ev1 = {"id": "custom-uuid-42", "event_name": "TestEvent"}
    norm1 = EventNormalizer.normalize(ev1)
    assert norm1.event_id == "custom-uuid-42"

    # Missing ID generates unique identifier
    ev2 = {"event_name": "TestEvent2", "time": "2026-11-10T10:00:00Z"}
    norm2 = EventNormalizer.normalize(ev2)
    assert norm2.event_id.startswith("EVT-")


def test_batch_normalization():
    """Test batch normalization handles heterogeneous lists and corrupted items gracefully."""
    items = [
        {"source": "aws.iam", "event_name": "AttachUserPolicy", "severity": "HIGH"},
        {"source": "aws.guardduty", "type": "Trojan:EC2/DNSDataExfiltration", "severity": 9.2},
        {"source": "ml.anomaly", "risk": 0.6, "reasons": ["volume spike"]},
        "not-a-dict",  # Corrupted element
    ]

    normalized = EventNormalizer.normalize_batch(items)
    assert len(normalized) == 4
    assert normalized[0].source == "CloudTrail"
    assert normalized[1].source == "GuardDuty"
    assert normalized[1].severity == "CRITICAL"
    assert normalized[2].source == "MLService"
    assert normalized[3].source == "SecurityEvent"
    assert normalized[3].raw == {"raw_payload": "not-a-dict"}
