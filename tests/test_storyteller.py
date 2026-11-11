"""Unit tests for Phase 5 - AI Attack Storytelling Engine."""

import os
import sys
import pytest

# Ensure dashboard-backend is in sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dashboard-backend"))

from incident_builder import IncidentBuilder
from normalization import EventNormalizer
from storyteller import AttackStory, AttackStoryteller, VerificationLevel


def test_storyteller_answers_seven_questions():
    """Verify that the AttackStory explicitly answers the 7 mandatory investigation questions."""
    builder = IncidentBuilder()

    # Event 1: Admin policy attached to compromised user
    e1 = EventNormalizer.normalize({
        "id": "EVT-CT-001",
        "source": "aws.iam",
        "event_name": "AttachUserPolicy",
        "user_identity": "compromised-admin",
        "source_ip": "198.51.100.23",
        "resource": "arn:aws:iam::aws:policy/AdministratorAccess",
        "time": "2026-11-10T10:01:00Z",
        "severity": "HIGH",
    })

    # Event 2: EC2 discovery API
    e2 = EventNormalizer.normalize({
        "id": "EVT-CT-002",
        "source": "aws.ec2",
        "event_name": "DescribeInstances",
        "user_identity": "compromised-admin",
        "source_ip": "198.51.100.23",
        "resource": "EC2",
        "time": "2026-11-10T10:03:00Z",
        "severity": "MEDIUM",
    })

    # Event 3: GuardDuty finding
    e3 = EventNormalizer.normalize({
        "id": "EVT-GD-003",
        "source": "aws.guardduty",
        "event_name": "UnauthorizedAccess:EC2/SSHBruteForce",
        "user_identity": "compromised-admin",
        "source_ip": "198.51.100.23",
        "resource": "i-taiga-server",
        "severity": 8.5,
        "time": "2026-11-10T10:05:00Z",
    })

    # Event 4: ML behavioral anomaly
    e4 = EventNormalizer.normalize({
        "id": "EVT-ML-004",
        "source": "ml.anomaly",
        "window_start": "2026-11-10T10:07:00Z",
        "risk": 0.88,
        "anomaly_score": 0.75,
        "reasons": ["model: unusual combination of events", "rule: high-severity finding"],
        "severity": "CRITICAL",
    })

    incidents = builder.ingest_events([e1, e2, e3, e4])
    assert len(incidents) == 1
    inc = incidents[0]

    story = AttackStoryteller.generate_story(inc)

    # Question 1: What happened?
    assert len(story.what_happened) > 30
    assert "compromised-admin" in story.what_happened
    assert "AttachUserPolicy" in story.what_happened

    # Question 2: When did it happen?
    assert "2026-11-10T10:01:00Z" in story.when_did_it_happen
    assert "6.0 minutes" in story.when_did_it_happen or "6 minutes" in story.when_did_it_happen

    # Question 3: Which events are related?
    assert len(story.which_events_are_related) == 4
    event_ids = [e["event_id"] for e in story.which_events_are_related]
    assert "EVT-CT-001" in event_ids
    assert "EVT-GD-003" in event_ids

    # Question 4: Why are they considered related?
    assert len(story.why_are_they_related) >= 1
    reasons_str = " ".join(story.why_are_they_related)
    assert "compromised-admin" in reasons_str or "198.51.100.23" in reasons_str

    # Question 5: What evidence supports the hypothesis?
    assert len(story.evidence_supporting_hypothesis) == 4
    assert any(e["observed_action"] for e in story.evidence_supporting_hypothesis)

    # Question 6: What could the attacker be attempting?
    assert len(story.what_attacker_could_be_attempting) > 30
    assert "adversary" in story.what_attacker_could_be_attempting.lower()

    # Question 7: What should the security analyst investigate?
    assert len(story.analyst_investigation_guide) >= 3
    guide_str = " ".join(story.analyst_investigation_guide)
    assert "IAM policy" in guide_str or "privilege" in guide_str.lower()
    assert "investigate" in guide_str.lower() or "verify" in guide_str.lower()

    # Epistemic Integrity Checks
    assert story.verification_level != "CONFIRMED_ATTACK"
    assert len(story.alternative_explanations) >= 2
    assert any("administrator" in a.lower() or "devops" in a.lower() for a in story.alternative_explanations)

    # Dictionary representation
    d = story.to_dict()
    q = d["investigation_questions"]
    assert "what_happened" in q
    assert "when_did_it_happen" in q
    assert "which_events_are_related" in q
    assert "why_are_they_related" in q
    assert "evidence_supporting_hypothesis" in q
    assert "what_attacker_could_be_attempting" in q
    assert "what_should_analyst_investigate" in q
