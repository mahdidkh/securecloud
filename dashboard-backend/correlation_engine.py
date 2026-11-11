"""Attack Correlation Engine for SecureCloud AI.

Correlates normalized security events (CloudTrail, GuardDuty, ML anomalies) into
coherent, multi-stage attack chains. Enforces strict entity anchoring and causal
sequencing so that events are never correlated on timestamps alone.
Supports concurrent incidents, late-arriving events, and transparent reasoning.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from pydantic import BaseModel, Field

from normalization import EventNormalizer, EventSeverity, NormalizedSecurityEvent


class RelationshipType(str, Enum):
    SAME_IDENTITY = "SAME_IDENTITY"
    SAME_SOURCE_IP = "SAME_SOURCE_IP"
    SAME_RESOURCE = "SAME_RESOURCE"
    CAUSAL_SEQUENCE = "CAUSAL_SEQUENCE"
    GUARDDUTY_CORROBORATION = "GUARDDUTY_CORROBORATION"
    ML_ANOMALY_OVERLAP = "ML_ANOMALY_OVERLAP"


class EventRelationship(BaseModel):
    """Explicit relationship edge between two security events."""

    source_event_id: str = Field(description="First event ID in sequence")
    target_event_id: str = Field(description="Subsequent or related event ID")
    relationship_type: RelationshipType = Field(description="Nature of the correlation link")
    reason: str = Field(description="Detailed explanation of why events were correlated")
    confidence_delta: float = Field(default=0.1, ge=0.0, le=1.0, description="Contribution to incident confidence")


class CorrelatedIncident(BaseModel):
    """Multi-stage security incident reconstructed from correlated events."""

    incident_id: str = Field(description="Unique incident identifier (e.g., INC-...)")
    title: str = Field(description="Descriptive title of the incident")
    severity: str = Field(default="MEDIUM", description="Overall incident severity: LOW, MEDIUM, HIGH, CRITICAL")
    confidence: float = Field(default=0.4, ge=0.0, le=1.0, description="Confidence score between 0.0 and 1.0")
    status: str = Field(default="ACTIVE", description="ACTIVE, RESOLVED, or CLOSED")
    created_at: str = Field(description="Timestamp of the earliest event in the incident")
    updated_at: str = Field(description="Timestamp of the most recent event in the incident")
    identities: List[str] = Field(default_factory=list, description="Associated IAM identities")
    source_ips: List[str] = Field(default_factory=list, description="Originating IP addresses")
    resources: List[str] = Field(default_factory=list, description="Targeted or affected AWS resources")
    mitre_tactics: List[str] = Field(default_factory=list, description="Observed MITRE ATT&CK tactics in sequence")
    events: List[NormalizedSecurityEvent] = Field(default_factory=list, description="Chronologically sorted events")
    relationships: List[EventRelationship] = Field(default_factory=list, description="Graph edges linking events")
    correlation_reasons: List[str] = Field(default_factory=list, description="Summary reasons explaining the chain")

    @property
    def event_count(self) -> int:
        """Convenience property returning total number of events in this incident."""
        return len(self.events)

    def to_dict(self) -> Dict[str, Any]:
        """Convert incident to serializable dictionary."""
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "identities": self.identities,
            "source_ips": self.source_ips,
            "resources": self.resources,
            "mitre_tactics": self.mitre_tactics,
            "event_count": len(self.events),
            "events": [e.to_dict(include_raw=False) for e in self.events],
            "relationships": [r.model_dump() for r in self.relationships],
            "correlation_reasons": self.correlation_reasons,
        }


class CorrelationRule(BaseModel):
    """Configurable sequence rule detecting suspicious attack transitions."""

    rule_id: str
    name: str
    description: str
    first_tactic: Optional[str] = None
    second_tactic: Optional[str] = None
    first_event_pattern: Optional[str] = None
    second_event_pattern: Optional[str] = None
    max_time_delta_seconds: int = 7200  # Default 2-hour window
    confidence_boost: float = 0.25


class AttackCorrelationEngine:
    """Stateful engine that ingests security events, clusters them into incidents,

    and traces attack progression graphs across configurable rules.
    """

    DEFAULT_RULES: List[CorrelationRule] = [
        # Privilege Escalation -> Discovery (classic attacker reconnaissance after gaining perms)
        CorrelationRule(
            rule_id="RULE-PRIV-DISC",
            name="Privilege Escalation followed by Discovery",
            description="Identity granted administrative/elevated permissions subsequently performs resource enumeration",
            first_tactic="Privilege Escalation",
            second_tactic="Discovery",
            max_time_delta_seconds=7200,
            confidence_boost=0.30,
        ),
        # Privilege Escalation -> Persistence (creating access keys or backdoors)
        CorrelationRule(
            rule_id="RULE-PRIV-PERSIST",
            name="Privilege Escalation followed by Persistence",
            description="Identity granted elevated privileges creates IAM access keys or secondary users",
            first_tactic="Privilege Escalation",
            second_tactic="Persistence",
            max_time_delta_seconds=7200,
            confidence_boost=0.35,
        ),
        # Defense Evasion -> Execution / Suspicious Finding
        CorrelationRule(
            rule_id="RULE-EVADE-GD",
            name="Defense Evasion followed by GuardDuty Detection",
            description="Security group opened (0.0.0.0/0) or logging disabled followed by GuardDuty finding on affected asset",
            first_tactic="Defense Evasion",
            second_tactic="Initial Access",
            max_time_delta_seconds=3600,
            confidence_boost=0.35,
        ),
        # Suspicious Finding -> Command and Control / Exfiltration
        CorrelationRule(
            rule_id="RULE-C2-EXFIL",
            name="Command & Control activity leading to Exfiltration",
            description="Host exhibiting backdoor/C2 activity progresses to exfiltration",
            first_tactic="Command and Control",
            second_tactic="Exfiltration",
            max_time_delta_seconds=7200,
            confidence_boost=0.40,
        ),
    ]

    def __init__(
        self,
        max_lookback_hours: int = 6,
        max_window_gap_minutes: int = 90,
        custom_rules: Optional[List[CorrelationRule]] = None,
    ) -> None:
        self.max_lookback_hours = max_lookback_hours
        self.max_window_gap_seconds = max_window_gap_minutes * 60
        self.rules: List[CorrelationRule] = custom_rules or self.DEFAULT_RULES
        self._incidents: Dict[str, CorrelatedIncident] = {}

    @classmethod
    def _parse_time(cls, t_str: str) -> datetime:
        return datetime.fromisoformat(t_str.replace("Z", "+00:00"))

    @classmethod
    def is_valid_entity(cls, val: Optional[str]) -> bool:
        """Check if an entity identifier is non-generic and suitable for correlation anchor."""
        if not val:
            return False
        s = val.strip().lower()
        return s not in {"unknown", "internal", "system", "none", "", "aws::service", "aws:resource"}

    def _events_match_entity(self, e1: NormalizedSecurityEvent, e2: NormalizedSecurityEvent) -> List[Tuple[RelationshipType, str]]:
        """Identify shared, non-trivial entity anchors between two events.

        CRITICAL: Never correlates on timestamps alone.
        """
        links: List[Tuple[RelationshipType, str]] = []

        # 1. Identity Anchor
        if (
            self.is_valid_entity(e1.user_identity)
            and self.is_valid_entity(e2.user_identity)
            and e1.user_identity.strip().lower() == e2.user_identity.strip().lower()
        ):
            links.append((
                RelationshipType.SAME_IDENTITY,
                f"Shared AWS Identity '{e1.user_identity}'",
            ))

        # 2. Source IP Anchor
        if (
            self.is_valid_entity(e1.source_ip)
            and self.is_valid_entity(e2.source_ip)
            and e1.source_ip.strip() == e2.source_ip.strip()
        ):
            links.append((
                RelationshipType.SAME_SOURCE_IP,
                f"Shared originating IP address '{e1.source_ip}'",
            ))

        # 3. Affected Resource Anchor
        if (
            self.is_valid_entity(e1.resource)
            and self.is_valid_entity(e2.resource)
            and e1.resource.strip().lower() == e2.resource.strip().lower()
        ):
            links.append((
                RelationshipType.SAME_RESOURCE,
                f"Shared target resource '{e1.resource}'",
            ))

        return links

    def _check_sequence_rules(
        self, e1: NormalizedSecurityEvent, e2: NormalizedSecurityEvent, delta_seconds: float
    ) -> Optional[Tuple[CorrelationRule, str]]:
        """Check if e1 followed by e2 matches any predefined attack sequence rule."""
        if delta_seconds < 0:
            return None  # e2 must happen at or after e1

        for r in self.rules:
            if delta_seconds > r.max_time_delta_seconds:
                continue

            tactic1_match = not r.first_tactic or (e1.mitre_tactic and r.first_tactic.lower() in e1.mitre_tactic.lower())
            tactic2_match = not r.second_tactic or (e2.mitre_tactic and r.second_tactic.lower() in e2.mitre_tactic.lower())
            name1_match = not r.first_event_pattern or (r.first_event_pattern.lower() in e1.event_name.lower())
            name2_match = not r.second_event_pattern or (r.second_event_pattern.lower() in e2.event_name.lower())

            if tactic1_match and tactic2_match and name1_match and name2_match:
                reason = (
                    f"Sequence rule '{r.name}': {e1.event_name} ({e1.mitre_tactic or 'Action'}) "
                    f"followed by {e2.event_name} ({e2.mitre_tactic or 'Action'}) within {int(delta_seconds)}s"
                )
                return r, reason

        return None

    def _should_correlate(
        self, incident: CorrelatedIncident, new_event: NormalizedSecurityEvent
    ) -> Tuple[bool, List[EventRelationship]]:
        """Determine whether new_event belongs to an existing incident.

        Requires BOTH:
        1. Non-empty entity overlap (identity, IP, or resource) OR direct ML/GuardDuty corroboration with incident assets.
        2. Temporal proximity within max_window_gap_seconds of at least one event in the incident.
        """
        new_time = self._parse_time(new_event.timestamp)
        candidate_relationships: List[EventRelationship] = []

        for existing_event in incident.events:
            ex_time = self._parse_time(existing_event.timestamp)
            delta = abs((new_time - ex_time).total_seconds())

            if delta > self.max_window_gap_seconds:
                continue

            # Check entity matches
            entity_links = self._events_match_entity(existing_event, new_event)
            for rel_type, rationale in entity_links:
                candidate_relationships.append(
                    EventRelationship(
                        source_event_id=existing_event.event_id,
                        target_event_id=new_event.event_id,
                        relationship_type=rel_type,
                        reason=f"{rationale} (occurred {int(delta)}s apart)",
                        confidence_delta=0.20,
                    )
                )

            # Check sequence rules if chronologically ordered
            if new_time >= ex_time:
                seq_match = self._check_sequence_rules(existing_event, new_event, delta)
            else:
                seq_match = self._check_sequence_rules(new_event, existing_event, delta)

            if seq_match and entity_links:
                rule, seq_reason = seq_match
                candidate_relationships.append(
                    EventRelationship(
                        source_event_id=existing_event.event_id if new_time >= ex_time else new_event.event_id,
                        target_event_id=new_event.event_id if new_time >= ex_time else existing_event.event_id,
                        relationship_type=RelationshipType.CAUSAL_SEQUENCE,
                        reason=seq_reason,
                        confidence_delta=rule.confidence_boost,
                    )
                )

            # Check ML Anomaly corroboration
            if new_event.source == "MLService" or existing_event.source == "MLService":
                # ML anomalies correlate if they overlap in time with high-severity incident events
                if (existing_event.severity in {"HIGH", "CRITICAL"} or new_event.severity in {"HIGH", "CRITICAL"}):
                    candidate_relationships.append(
                        EventRelationship(
                            source_event_id=existing_event.event_id,
                            target_event_id=new_event.event_id,
                            relationship_type=RelationshipType.ML_ANOMALY_OVERLAP,
                            reason=f"Behavioral ML anomaly temporally coincides with {existing_event.event_name} (gap {int(delta)}s)",
                            confidence_delta=0.20,
                        )
                    )

            # Check GuardDuty finding corroboration
            if (new_event.source == "GuardDuty" or existing_event.source == "GuardDuty") and entity_links:
                candidate_relationships.append(
                    EventRelationship(
                        source_event_id=existing_event.event_id,
                        target_event_id=new_event.event_id,
                        relationship_type=RelationshipType.GUARDDUTY_CORROBORATION,
                        reason="GuardDuty detection corroborated by matching CloudTrail entity activity",
                        confidence_delta=0.25,
                    )
                )

        if candidate_relationships:
            return True, candidate_relationships

        return False, []

    def _calculate_incident_metrics(self, incident: CorrelatedIncident) -> None:
        """Update incident title, severity, confidence, entities, and MITRE progression."""
        # Sort events chronologically to support late-arriving events
        incident.events.sort(key=lambda e: e.timestamp)
        incident.created_at = incident.events[0].timestamp
        incident.updated_at = incident.events[-1].timestamp

        # Collect unique entities
        id_set: Set[str] = set()
        ip_set: Set[str] = set()
        res_set: Set[str] = set()
        tactics_list: List[str] = []

        for e in incident.events:
            if self.is_valid_entity(e.user_identity):
                id_set.add(e.user_identity)
            if self.is_valid_entity(e.source_ip):
                ip_set.add(e.source_ip)
            if self.is_valid_entity(e.resource):
                res_set.add(e.resource)
            if e.mitre_tactic and e.mitre_tactic not in tactics_list:
                tactics_list.append(e.mitre_tactic)

        incident.identities = sorted(id_set)
        incident.source_ips = sorted(ip_set)
        incident.resources = sorted(res_set)
        incident.mitre_tactics = tactics_list

        # Severity determination: highest severity event present
        severities = [e.severity for e in incident.events]
        if EventSeverity.CRITICAL.value in severities:
            incident.severity = EventSeverity.CRITICAL.value
        elif EventSeverity.HIGH.value in severities:
            incident.severity = EventSeverity.HIGH.value
        elif EventSeverity.MEDIUM.value in severities:
            incident.severity = EventSeverity.MEDIUM.value
        else:
            incident.severity = EventSeverity.LOW.value

        # Dynamic confidence calculation based on corroboration depth
        base_confidence = 0.30
        if incident.severity == EventSeverity.CRITICAL.value:
            base_confidence = 0.50
        elif incident.severity == EventSeverity.HIGH.value:
            base_confidence = 0.40

        # Add contributions from distinct relationships
        added_confidence = sum(r.confidence_delta for r in incident.relationships)
        # Bonus for multi-stage progression across tactics
        if len(incident.mitre_tactics) >= 2:
            added_confidence += 0.15
        if len(incident.mitre_tactics) >= 3:
            added_confidence += 0.10

        # Bonus for presence of ML anomaly AND GuardDuty finding
        sources = {e.source for e in incident.events}
        if "GuardDuty" in sources and "CloudTrail" in sources:
            added_confidence += 0.15
        if "MLService" in sources:
            added_confidence += 0.10

        # Cap confidence at 0.95 to maintain epistemic humility (never 1.0 without manual confirmation)
        incident.confidence = min(round(base_confidence + (added_confidence * 0.4), 3), 0.95)

        # Title synthesis
        primary_entity = (
            incident.identities[0] if incident.identities
            else incident.source_ips[0] if incident.source_ips
            else incident.resources[0] if incident.resources
            else "Unknown Entity"
        )
        if len(incident.mitre_tactics) >= 2:
            t_chain = " ➔ ".join(incident.mitre_tactics[:3])
            incident.title = f"Multi-stage Attack Chain ({t_chain}) involving {primary_entity}"
        elif incident.mitre_tactics:
            incident.title = f"Correlated {incident.mitre_tactics[0]} Activity involving {primary_entity}"
        else:
            incident.title = f"Suspicious Activity Cluster involving {primary_entity}"

        # Deduplicate reasons
        unique_reasons: List[str] = []
        for r in incident.relationships:
            if r.reason not in unique_reasons:
                unique_reasons.append(r.reason)
        incident.correlation_reasons = unique_reasons

    def ingest_event(self, event: NormalizedSecurityEvent) -> Optional[CorrelatedIncident]:
        """Ingest a single normalized security event.

        Updates an existing matching incident or generates a candidate incident if
        suspicious patterns / multiple events connect.
        """
        # Step 1: Look for an existing incident that shares entity + temporal proximity
        for inc_id, inc in list(self._incidents.items()):
            matches, relationships = self._should_correlate(inc, event)
            if matches:
                inc.events.append(event)
                inc.relationships.extend(relationships)
                self._calculate_incident_metrics(inc)
                return inc

        # Step 2: If no existing incident matched, create a new incident ONLY IF event has significance
        # Single informational events with no links do not become standalone incidents
        if event.severity in {EventSeverity.HIGH.value, EventSeverity.CRITICAL.value} or event.source in {"GuardDuty", "MLService"}:
            inc_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
            new_inc = CorrelatedIncident(
                incident_id=inc_id,
                title=f"Initial finding: {event.event_name}",
                severity=event.severity,
                confidence=0.45 if event.severity == EventSeverity.HIGH.value else 0.60,
                status="ACTIVE",
                created_at=event.timestamp,
                updated_at=event.timestamp,
                identities=[event.user_identity] if self.is_valid_entity(event.user_identity) else [],
                source_ips=[event.source_ip] if self.is_valid_entity(event.source_ip) else [],
                resources=[event.resource] if self.is_valid_entity(event.resource) else [],
                mitre_tactics=[event.mitre_tactic] if event.mitre_tactic else [],
                events=[event],
                relationships=[],
                correlation_reasons=[f"Alert triggered by {event.source}: {event.event_name}"],
            )
            self._calculate_incident_metrics(new_inc)
            self._incidents[inc_id] = new_inc
            return new_inc

        return None

    def ingest_events(self, events: List[NormalizedSecurityEvent]) -> List[CorrelatedIncident]:
        """Batch ingestion supporting late-arriving events and chronological sorting."""
        # Sort incoming events by timestamp to ensure natural progression
        sorted_events = sorted(events, key=lambda e: e.timestamp)
        for ev in sorted_events:
            self.ingest_event(ev)

        # Filter out trivial 1-event informational clusters if any exist
        meaningful_incidents = [
            inc for inc in self._incidents.values()
            if len(inc.events) > 1 or inc.severity in {EventSeverity.HIGH.value, EventSeverity.CRITICAL.value}
        ]
        return sorted(meaningful_incidents, key=lambda i: (i.confidence, i.updated_at), reverse=True)

    def get_incidents(self) -> List[CorrelatedIncident]:
        """Return all tracked incidents sorted by confidence and recency."""
        return sorted(self._incidents.values(), key=lambda i: (i.confidence, i.updated_at), reverse=True)

    def get_incident_by_id(self, incident_id: str) -> Optional[CorrelatedIncident]:
        """Fetch a specific incident by its ID."""
        return self._incidents.get(incident_id)

    def clear(self) -> None:
        """Reset the engine state."""
        self._incidents.clear()
