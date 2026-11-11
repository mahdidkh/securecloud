"""AI Attack Storytelling Engine for SecureCloud AI.

Synthesizes multi-stage security incidents and timelines into comprehensive,
evidence-grounded investigation stories answering the 7 core SOC questions:
1. What happened?
2. When did it happen?
3. Which events are related?
4. Why are they considered related?
5. What evidence supports the hypothesis?
6. What could the attacker be attempting?
7. What should the security analyst investigate?

Enforces strict epistemic integrity: never asserts confirmed compromise without
definitive proof and always provides plausible alternative benign explanations.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, Field

from incident_builder import IncidentBuilder, IncidentStatus, SecurityIncident
from normalization import EventNormalizer, NormalizedSecurityEvent
from timeline_generator import AttackTimeline, AttackTimelineGenerator, TimelineEntry


class VerificationLevel(str):
    UNCONFIRMED_HYPOTHESIS = "UNCONFIRMED_HYPOTHESIS"
    STRONGLY_CORROBORATED_ANOMALY = "STRONGLY_CORROBORATED_ANOMALY"
    CONFIRMED_INCIDENT = "CONFIRMED_INCIDENT"


class AttackStory(BaseModel):
    """Complete investigation story answering the 7 core cybersecurity questions."""

    incident_id: str
    incident_title: str
    severity: str
    confidence: float
    status: str
    verification_level: str

    # The 7 Core Questions:
    what_happened: str = Field(description="1. Concise narrative of the progression")
    when_did_it_happen: str = Field(description="2. Time window and milestones")
    which_events_are_related: List[Dict[str, Any]] = Field(description="3. Direct references to constituent events")
    why_are_they_related: List[str] = Field(description="4. Correlation rationales and entity anchors")
    evidence_supporting_hypothesis: List[Dict[str, Any]] = Field(description="5. Concrete telemetry evidence")
    what_attacker_could_be_attempting: str = Field(description="6. Suspected adversary objectives based on MITRE")
    analyst_investigation_guide: List[str] = Field(description="7. Prescriptive SOC playbook actions")

    alternative_explanations: List[str] = Field(description="Alternative benign scenarios to evaluate")
    timeline: AttackTimeline = Field(description="Full chronological timeline")

    def to_dict(self) -> Dict[str, Any]:
        """Convert story to serializable dictionary."""
        return {
            "incident_id": self.incident_id,
            "incident_title": self.incident_title,
            "severity": self.severity,
            "confidence": round(self.confidence, 2),
            "status": self.status,
            "verification_level": self.verification_level,
            "investigation_questions": {
                "what_happened": self.what_happened,
                "when_did_it_happen": self.when_did_it_happen,
                "which_events_are_related": self.which_events_are_related,
                "why_are_they_related": self.why_are_they_related,
                "evidence_supporting_hypothesis": self.evidence_supporting_hypothesis,
                "what_attacker_could_be_attempting": self.what_attacker_could_be_attempting,
                "what_should_analyst_investigate": self.analyst_investigation_guide,
            },
            "alternative_explanations": self.alternative_explanations,
            "timeline": self.timeline.to_dict(),
        }


class AttackStoryteller:
    """Generates analytical narrative stories answering the 7 core questions."""

    PLAYBOOK_ACTIONS = {
        "Privilege Escalation": [
            "Inspect the IAM policy attached to the identity and verify if authorization was approved via change management.",
            "Review CloudTrail for any subsequent STS AssumeRole or high-privilege API operations executed by this principal.",
            "If unauthorized, immediately detach the policy and rotate or deactivate associated access keys.",
        ],
        "Persistence": [
            "Check for newly created IAM access keys, login profiles, or temporary credentials associated with the actor.",
            "Verify whether any backdoor users or trust policy modifications were added to existing IAM roles.",
            "Revoke all active sessions via the AWS IAM console or AWS CLI (`aws iam delete-access-key`).",
        ],
        "Defense Evasion": [
            "Examine modified Security Group ingress rules (specifically rules permitting `0.0.0.0/0` on management ports 22, 80, 8080, 5432).",
            "Verify whether CloudTrail logging or GuardDuty detector settings were modified or temporarily disabled.",
            "Revert unapproved security group rules to known-good infrastructure-as-code baseline.",
        ],
        "Discovery": [
            "Evaluate whether resource enumeration (`Describe*`, `Get*`) exceeds normal baseline for this identity.",
            "Identify targeted services (EC2 instances, S3 buckets, RDS databases) to anticipate subsequent lateral movement.",
        ],
        "Initial Access": [
            "Inspect target host authentication logs (`/var/log/secure` or SSH logs) for successful unauthorized logins.",
            "Block malicious source IP address at VPC Network ACL or AWS WAF level.",
            "Verify if password brute force or key compromise preceded the access.",
        ],
        "Command and Control": [
            "Isolate the affected EC2 instance from the subnet by applying an emergency quarantine security group.",
            "Capture memory and disk forensic snapshots before stopping or terminating the instance.",
            "Inspect outbound network connections for DNS tunneling or C&C beaconing destinations.",
        ],
        "Anomaly Detection": [
            "Review API call volume distribution during the flagged window to confirm abnormal traffic spikes.",
            "Correlate with active operational maintenance windows, batch ETL pipelines, or automated tests.",
        ],
    }

    @classmethod
    def _determine_verification_level(cls, incident: SecurityIncident, timeline: AttackTimeline) -> str:
        """Assign epistemic verification level strictly based on evidence strength."""
        has_guardduty = any(e.event_source == "GuardDuty" for e in timeline.entries)
        has_high_cloudtrail = any(e.severity in {"HIGH", "CRITICAL"} and e.event_source == "CloudTrail" for e in timeline.entries)
        has_ml = any(e.event_source == "MLService" for e in timeline.entries)

        if incident.confidence >= 0.80 and has_guardduty and has_high_cloudtrail:
            return VerificationLevel.STRONGLY_CORROBORATED_ANOMALY
        if incident.confidence >= 0.65:
            return VerificationLevel.STRONGLY_CORROBORATED_ANOMALY
        return VerificationLevel.UNCONFIRMED_HYPOTHESIS

    @classmethod
    def _build_what_happened(cls, incident: SecurityIncident, timeline: AttackTimeline) -> str:
        """1. What happened? - Factual step-by-step narrative."""
        if not timeline.entries:
            return "No activity recorded."

        step_summaries = []
        for e in timeline.entries:
            step_summaries.append(f"At {e.time_display}, {e.event_description}")

        narrative = ". ".join(step_summaries) + "."
        actor = incident.affected_identities[0] if incident.affected_identities else (
            incident.source_ips[0] if incident.source_ips else "an external entity"
        )
        return (
            f"The platform identified a sequence of {len(timeline.entries)} potentially correlated security events "
            f"involving {actor}. {narrative}"
        )

    @classmethod
    def _build_when_did_it_happen(cls, incident: SecurityIncident, timeline: AttackTimeline) -> str:
        """2. When did it happen? - Chronological boundaries and duration."""
        return (
            f"The activity began at {timeline.start_time} and latest activity was recorded at {timeline.end_time}. "
            f"The entire sequence unfolded over a duration of {timeline.duration_minutes:.1f} minutes."
        )

    @classmethod
    def _build_which_events_are_related(cls, timeline: AttackTimeline) -> List[Dict[str, Any]]:
        """3. Which events are related? - Event references and identifiers."""
        related = []
        for e in timeline.entries:
            related.append({
                "step": e.step_number,
                "event_id": e.original_event_reference.get("event_id"),
                "source": e.event_source,
                "event_name": e.original_event_reference.get("event_name"),
                "timestamp": e.timestamp,
                "severity": e.severity,
            })
        return related

    @classmethod
    def _build_why_are_they_related(cls, incident: SecurityIncident, timeline: AttackTimeline) -> List[str]:
        """4. Why are they considered related? - Explicit correlation anchors."""
        reasons = list(incident.correlation_reasons)
        if incident.affected_identities:
            reasons.append(f"Unified AWS IAM identity: {', '.join(incident.affected_identities)}")
        if incident.source_ips:
            reasons.append(f"Shared originating IP address: {', '.join(incident.source_ips)}")
        if incident.affected_resources:
            reasons.append(f"Common target resources: {', '.join(incident.affected_resources)}")
        return list(dict.fromkeys(reasons))

    @classmethod
    def _build_evidence(cls, timeline: AttackTimeline) -> List[Dict[str, Any]]:
        """5. What evidence supports the hypothesis? - Telemetry proof."""
        evidence_items = []
        for e in timeline.entries:
            evidence_items.append({
                "event_id": e.original_event_reference.get("event_id"),
                "telemetry_source": e.event_source,
                "timestamp": e.timestamp,
                "observed_action": e.event_description,
                "severity": e.severity,
                "raw_reference": {k: v for k, v in e.original_event_reference.items() if k not in {"raw"}},
            })
        return evidence_items

    @classmethod
    def _build_attacker_intent(cls, incident: SecurityIncident) -> str:
        """6. What could the attacker be attempting? - Objective hypothesis."""
        tactics = incident.mitre_tactics
        if "Privilege Escalation" in tactics and "Persistence" in tactics:
            return (
                "The adversary appears to be attempting long-term persistence in the AWS environment by granting "
                "administrative rights and creating secondary access credentials to survive primary account recovery."
            )
        if "Privilege Escalation" in tactics and "Discovery" in tactics:
            return (
                "The adversary appears to be exploring cloud assets (EC2, RDS, S3) under newly elevated privileges "
                "to locate sensitive databases or production services (such as Taiga) for lateral movement or data extraction."
            )
        if "Defense Evasion" in tactics and "Initial Access" in tactics:
            return (
                "The adversary appears to be altering security perimeter defenses (Security Groups) to enable direct "
                "inbound access to protected workloads and bypass ingress filtering."
            )
        if "Command and Control" in tactics:
            return (
                "The adversary may have compromised a workload and established an active external communication channel "
                "for command execution, payload delivery, or exfiltration."
            )
        return (
            "The adversary may be conducting preliminary reconnaissance or testing permissions to identify "
            "vulnerabilities in the cloud posture."
        )

    @classmethod
    def _build_investigation_guide(cls, incident: SecurityIncident) -> List[str]:
        """7. What should the security analyst investigate? - Prescriptive checklist."""
        checklist: List[str] = [
            f"Verify the authenticity of activities associated with identity '{incident.affected_identities[0] if incident.affected_identities else 'active actor'}'.",
        ]
        for t in incident.mitre_tactics:
            actions = cls.PLAYBOOK_ACTIONS.get(t, [])
            for a in actions:
                if a not in checklist:
                    checklist.append(a)

        checklist.append("Document findings and update incident status (INVESTIGATING ➔ RESOLVED or FALSE_POSITIVE).")
        return checklist

    @classmethod
    def _build_alternative_explanations(cls, incident: SecurityIncident) -> List[str]:
        """Alternative benign hypotheses (strictly avoiding false certainty)."""
        alternatives = [
            "Legitimate systems administrator performing planned infrastructure modifications or emergency troubleshooting.",
            "Automated DevOps / Terraform / CI-CD pipeline applying infrastructure changes during scheduled deployments.",
        ]
        if "Anomaly Detection" in incident.mitre_tactics:
            alternatives.append("Anticipated traffic surge or bulk batch data processing triggering volume thresholds.")
        return alternatives

    @classmethod
    def generate_story(
        cls,
        incident: Union[SecurityIncident, Dict[str, Any]],
        timeline: Optional[AttackTimeline] = None,
    ) -> AttackStory:
        """Produce the complete AttackStory answering all 7 questions."""
        if not isinstance(incident, SecurityIncident):
            # Parse dict into SecurityIncident
            builder = IncidentBuilder()
            incident = builder.build_from_correlated(incident) if hasattr(incident, "events") else SecurityIncident(**incident)

        tl = timeline or AttackTimelineGenerator.generate_timeline(incident)
        verif_level = cls._determine_verification_level(incident, tl)

        return AttackStory(
            incident_id=incident.incident_id,
            incident_title=incident.title,
            severity=incident.severity,
            confidence=incident.confidence,
            status=incident.status.value if hasattr(incident.status, "value") else str(incident.status),
            verification_level=verif_level,
            what_happened=cls._build_what_happened(incident, tl),
            when_did_it_happen=cls._build_when_did_it_happen(incident, tl),
            which_events_are_related=cls._build_which_events_are_related(tl),
            why_are_they_related=cls._build_why_are_they_related(incident, tl),
            evidence_supporting_hypothesis=cls._build_evidence(tl),
            what_attacker_could_be_attempting=cls._build_attacker_intent(incident),
            analyst_investigation_guide=cls._build_investigation_guide(incident),
            alternative_explanations=cls._build_alternative_explanations(incident),
            timeline=tl,
        )
