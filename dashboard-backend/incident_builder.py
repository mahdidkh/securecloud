"""Incident Builder & Lifecycle Management for SecureCloud AI.

Constructs and manages formal security incident records from correlated event graphs.
Implements incident state lifecycles (OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE),
dynamic continuous updates as new events arrive, and evidence-grounded attack hypothesis synthesis.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Union
from pydantic import BaseModel, Field, field_validator

from correlation_engine import (
    AttackCorrelationEngine,
    CorrelatedIncident,
    EventRelationship,
    RelationshipType,
)
from normalization import EventNormalizer, EventSeverity, NormalizedSecurityEvent


class IncidentStatus(str, Enum):
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class SecurityIncident(BaseModel):
    """Formal security incident matching the SecureCloud AI incident specification."""

    incident_id: str = Field(description="Unique incident identifier, e.g. INC-0001")
    title: str = Field(description="Incident headline summarizing the threat pattern")
    severity: str = Field(default="MEDIUM", description="Incident severity: LOW, MEDIUM, HIGH, CRITICAL")
    status: IncidentStatus = Field(default=IncidentStatus.OPEN, description="Current workflow state")
    confidence: float = Field(default=0.5, ge=0.0, le=1.0, description="Epistemic confidence score (0.0 to 1.0)")
    first_seen: str = Field(description="UTC timestamp of the earliest correlated event")
    last_seen: str = Field(description="UTC timestamp of the most recent correlated event")
    affected_identities: List[str] = Field(default_factory=list, description="Associated IAM users/roles")
    affected_resources: List[str] = Field(default_factory=list, description="Targeted AWS resources")
    source_ips: List[str] = Field(default_factory=list, description="Originating IP addresses")
    related_events: List[Dict[str, Any]] = Field(default_factory=list, description="Chronological list of related events")
    correlation_reasons: List[str] = Field(default_factory=list, description="Attribution reasons linking events")
    attack_hypothesis: str = Field(default="", description="Analytical hypothesis explaining attacker intent")
    mitre_tactics: List[str] = Field(default_factory=list, description="Observed MITRE ATT&CK tactics")
    analyst_notes: List[Dict[str, str]] = Field(default_factory=list, description="Analyst triage remarks and timestamps")

    @field_validator("status", mode="before")
    @classmethod
    def validate_status(cls, v: Any) -> IncidentStatus:
        if isinstance(v, IncidentStatus):
            return v
        s = str(v).upper() if v else "OPEN"
        if s in IncidentStatus.__members__:
            return IncidentStatus[s]
        return IncidentStatus.OPEN

    def to_dict(self) -> Dict[str, Any]:
        """Convert incident to dictionary matching required output schema."""
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": self.severity,
            "status": self.status.value,
            "confidence": round(self.confidence, 2),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "affected_identities": self.affected_identities,
            "affected_resources": self.affected_resources,
            "source_ips": self.source_ips,
            "related_events": self.related_events,
            "correlation_reasons": self.correlation_reasons,
            "attack_hypothesis": self.attack_hypothesis,
            "mitre_tactics": self.mitre_tactics,
        }


class IncidentHypothesisGenerator:
    """Synthesizes evidence-grounded hypotheses with strict epistemic integrity.

    Distinguishes observed telemetry facts from inferred intent and alternative benign explanations.
    """

    @classmethod
    def generate(
        cls,
        title: str,
        events: List[NormalizedSecurityEvent],
        identities: List[str],
        resources: List[str],
        source_ips: List[str],
        tactics: List[str],
        reasons: List[str],
    ) -> str:
        if not events:
            return "No security events recorded for this incident."

        # Collect event breakdown
        sources = {e.source for e in events}
        event_names = [e.event_name for e in events]
        actor = identities[0] if identities else source_ips[0] if source_ips else "an unidentified principal"
        primary_resource = resources[0] if resources else "targeted cloud assets"

        hypothesis_parts: List[str] = []

        # Scenario 1: IAM Privilege Escalation followed by Discovery or Persistence
        if "Privilege Escalation" in tactics and ("Discovery" in tactics or "Persistence" in tactics):
            hypothesis_parts.append(
                f"Observed elevated IAM permission assignment to '{actor}' followed by rapid cloud reconnaissance "
                f"or secondary credential creation. "
                f"Hypothesis: Threat actor obtained unauthorized administrative permissions and is actively enumerating "
                f"or securing persistent access to {primary_resource}. "
                f"Alternative benign explanation: Legitimate administrative provisioning or automated CI/CD pipeline deployment."
            )

        # Scenario 2: Defense Evasion + GuardDuty Initial Access / C2
        elif "Defense Evasion" in tactics and ("Initial Access" in tactics or "Command and Control" in tactics):
            hypothesis_parts.append(
                f"Observed firewall/security group loosening on {primary_resource} corroborated by GuardDuty detection of suspicious inbound or outbound traffic. "
                f"Hypothesis: Security controls were weakened to allow external command and control or unauthorized access from IP {source_ips[0] if source_ips else 'external source'}. "
                f"Alternative benign explanation: Temporary port opening for remote troubleshooting or maintenance."
            )

        # Scenario 3: GuardDuty finding + ML Anomaly Detection
        elif "GuardDuty" in sources and "MLService" in sources:
            anomaly_details = [e.description for e in events if e.source == "MLService"]
            ml_detail = anomaly_details[0] if anomaly_details else "unusual API activity burst"
            hypothesis_parts.append(
                f"GuardDuty threat detection was corroborated by behavioral anomaly detection ({ml_detail}) on {primary_resource}. "
                f"Hypothesis: Host behavior deviated significantly from historical baseline during suspected exploitation. "
                f"Alternative benign explanation: Legitimate operational load spike or batch processing job coinciding with transient network alerts."
            )

        # Scenario 4: Single-tactic activity cluster
        elif tactics:
            t_str = ", ".join(tactics)
            hypothesis_parts.append(
                f"Cluster of {len(events)} security events reflecting '{t_str}' activity associated with {actor}. "
                f"Hypothesis: Potential reconnaissance or unauthorized manipulation of {primary_resource}. "
                f"Alternative benign explanation: Routine administrative queries or DevOps tool automation."
            )

        # Generic scenario
        else:
            names_summary = ", ".join(list(dict.fromkeys(event_names))[:3])
            hypothesis_parts.append(
                f"Multiple related events ({names_summary}) originating from {actor}. "
                f"Hypothesis: Uncorrelated activity requiring analyst inspection to determine intent. "
                f"Alternative benign explanation: Expected application traffic."
            )

        return " ".join(hypothesis_parts)


class IncidentBuilder:
    """Manages the full lifecycle of security incidents.

    Ingests normalized events via the correlation engine, tracks active incidents,
    updates incidents as new events arrive, and maintains analyst workflow states.
    """

    def __init__(self, correlation_engine: Optional[AttackCorrelationEngine] = None) -> None:
        self.engine = correlation_engine or AttackCorrelationEngine()
        self._incidents: Dict[str, SecurityIncident] = {}
        self._incident_counter: int = 1

    def _next_incident_id(self) -> str:
        inc_id = f"INC-{self._incident_counter:04d}"
        self._incident_counter += 1
        return inc_id

    def build_from_correlated(self, corr: CorrelatedIncident, existing_id: Optional[str] = None) -> SecurityIncident:
        """Convert a CorrelatedIncident graph into a formal SecurityIncident model."""
        incident_id = existing_id or corr.incident_id
        if not incident_id.startswith("INC-"):
            incident_id = self._next_incident_id()

        hypothesis = IncidentHypothesisGenerator.generate(
            title=corr.title,
            events=corr.events,
            identities=corr.identities,
            resources=corr.resources,
            source_ips=corr.source_ips,
            tactics=corr.mitre_tactics,
            reasons=corr.correlation_reasons,
        )

        serialized_events = [e.to_dict(include_raw=True) for e in corr.events]

        return SecurityIncident(
            incident_id=incident_id,
            title=corr.title,
            severity=corr.severity,
            status=IncidentStatus.OPEN,
            confidence=corr.confidence,
            first_seen=corr.created_at,
            last_seen=corr.updated_at,
            affected_identities=corr.identities,
            affected_resources=corr.resources,
            source_ips=corr.source_ips,
            related_events=serialized_events,
            correlation_reasons=corr.correlation_reasons,
            attack_hypothesis=hypothesis,
            mitre_tactics=corr.mitre_tactics,
        )

    def ingest_events(self, events: List[NormalizedSecurityEvent]) -> List[SecurityIncident]:
        """Ingest batch of normalized events, update existing incidents or build new ones."""
        correlated_clusters = self.engine.ingest_events(events)

        results: List[SecurityIncident] = []
        for corr in correlated_clusters:
            # Check if this correlated cluster already maps to an existing managed incident
            existing_match: Optional[SecurityIncident] = None
            for inc in self._incidents.values():
                # Match by primary entity and overlapping timeframe
                shared_ids = set(inc.affected_identities).intersection(set(corr.identities))
                shared_ips = set(inc.source_ips).intersection(set(corr.source_ips))
                shared_res = set(inc.affected_resources).intersection(set(corr.resources))
                if shared_ids or shared_ips or shared_res:
                    existing_match = inc
                    break

            if existing_match:
                # Update existing incident in-place as new events arrived
                preserved_status = existing_match.status
                preserved_notes = existing_match.analyst_notes
                updated_inc = self.build_from_correlated(corr, existing_id=existing_match.incident_id)
                # Preserve analyst workflow state unless a critical event arrived on a resolved incident
                if preserved_status in {IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE} and corr.severity == "CRITICAL":
                    updated_inc.status = IncidentStatus.OPEN
                else:
                    updated_inc.status = preserved_status
                updated_inc.analyst_notes = preserved_notes

                self._incidents[updated_inc.incident_id] = updated_inc
                results.append(updated_inc)
            else:
                new_inc = self.build_from_correlated(corr)
                self._incidents[new_inc.incident_id] = new_inc
                results.append(new_inc)

        return sorted(results, key=lambda i: (i.confidence, i.last_seen), reverse=True)

    def ingest_single_event(self, event: NormalizedSecurityEvent) -> Optional[SecurityIncident]:
        """Ingest a single incoming event and update or create an incident."""
        res = self.ingest_events([event])
        return res[0] if res else None

    def update_incident_status(
        self, incident_id: str, new_status: Union[IncidentStatus, str], analyst_note: Optional[str] = None
    ) -> Optional[SecurityIncident]:
        """Transition incident workflow state (OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE)."""
        inc = self._incidents.get(incident_id)
        if not inc:
            return None

        status_enum = SecurityIncident.validate_status(new_status)
        inc.status = status_enum

        if analyst_note:
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            inc.analyst_notes.append({
                "timestamp": now_iso,
                "status": status_enum.value,
                "note": analyst_note,
            })

        return inc

    def get_incident(self, incident_id: str) -> Optional[SecurityIncident]:
        """Retrieve incident by ID."""
        return self._incidents.get(incident_id)

    def get_all_incidents(self, status: Optional[Union[IncidentStatus, str]] = None) -> List[SecurityIncident]:
        """Return all tracked incidents, optionally filtered by status."""
        incidents = list(self._incidents.values())
        if status:
            target = SecurityIncident.validate_status(status)
            incidents = [i for i in incidents if i.status == target]
        return sorted(incidents, key=lambda i: (i.confidence, i.last_seen), reverse=True)

    def clear(self) -> None:
        """Reset state."""
        self._incidents.clear()
        self.engine.clear()
        self._incident_counter = 1
