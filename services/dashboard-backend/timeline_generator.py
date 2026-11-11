"""Attack Timeline Generator for SecureCloud AI.

Transforms correlated security events into a verified, chronological attack timeline.
Each entry is directly traceable to the underlying raw telemetry (CloudTrail API call,
GuardDuty finding, ML anomaly score) and provides transparent correlation rationale.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, Field

from correlation_engine import CorrelatedIncident, EventRelationship, RelationshipType
from incident_builder import SecurityIncident
from normalization import EventNormalizer, NormalizedSecurityEvent


class TimelineEntry(BaseModel):
    """Single chronological step in an attack timeline."""

    step_number: int = Field(description="1-based chronological index of the attack phase")
    timestamp: str = Field(description="ISO 8601 UTC timestamp")
    time_display: str = Field(description="Human-friendly time label (e.g., 10:01 UTC)")
    event_description: str = Field(description="Clear explanation of the action or finding")
    event_source: str = Field(description="Telemetry source: CloudTrail, GuardDuty, MLService")
    severity: str = Field(description="Severity: LOW, MEDIUM, HIGH, CRITICAL")
    original_event_reference: Dict[str, Any] = Field(description="Traceable reference to the underlying telemetry")
    correlation_explanation: str = Field(description="Why this event belongs to the reconstructed attack chain")
    mitre_tactic: Optional[str] = Field(default=None, description="Associated MITRE tactic")
    mitre_technique: Optional[str] = Field(default=None, description="Associated MITRE technique ID")

    def to_dict(self) -> Dict[str, Any]:
        """Convert entry to serializable dictionary matching requirements."""
        return {
            "step_number": self.step_number,
            "timestamp": self.timestamp,
            "time_display": self.time_display,
            "event_description": self.event_description,
            "event_source": self.event_source,
            "severity": self.severity,
            "original_event_reference": self.original_event_reference,
            "correlation_explanation": self.correlation_explanation,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
        }


class AttackTimeline(BaseModel):
    """Complete chronological attack timeline for a security incident."""

    incident_id: str = Field(description="Identifier of the incident")
    incident_title: str = Field(description="Incident headline")
    start_time: str = Field(description="Earliest event timestamp")
    end_time: str = Field(description="Latest event timestamp")
    duration_minutes: float = Field(default=0.0, description="Total incident span in minutes")
    entries: List[TimelineEntry] = Field(default_factory=list, description="Chronological timeline steps")

    def to_dict(self) -> Dict[str, Any]:
        """Convert timeline to dictionary."""
        return {
            "incident_id": self.incident_id,
            "incident_title": self.incident_title,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_minutes": round(self.duration_minutes, 1),
            "step_count": len(self.entries),
            "timeline": [e.to_dict() for e in self.entries],
        }

    def render_summary_text(self) -> str:
        """Render clean, human-readable ASCII timeline."""
        lines = [
            f"=== Attack Timeline for {self.incident_id}: {self.incident_title} ===",
            f"Span: {self.start_time} -> {self.end_time} ({self.duration_minutes:.1f} minutes)",
            "",
        ]
        for e in self.entries:
            tag = f"[{e.mitre_tactic}]" if e.mitre_tactic else f"[{e.event_source}]"
            lines.append(f"{e.time_display} - {e.event_description} {tag} ({e.severity})")
            lines.append(f"   ↳ Correlation: {e.correlation_explanation}")
            lines.append(f"   ↳ Evidence Ref: Event ID '{e.original_event_reference.get('event_id')}' ({e.event_source})")
            lines.append("")
        return "\n".join(lines).strip()


class AttackTimelineGenerator:
    """Generates structured, traceable attack timelines from security events and graph edges."""

    @classmethod
    def _format_time_display(cls, iso_str: str) -> str:
        try:
            dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
            return dt.strftime("%H:%M UTC")
        except Exception:
            return iso_str

    @classmethod
    def _parse_time(cls, iso_str: str) -> datetime:
        try:
            return datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        except Exception:
            return datetime.now(timezone.utc)

    @classmethod
    def _build_event_reference(cls, ev: NormalizedSecurityEvent) -> Dict[str, Any]:
        """Build a verifiable telemetry reference object."""
        ref: Dict[str, Any] = {
            "event_id": ev.event_id,
            "source": ev.source,
            "event_name": ev.event_name,
            "timestamp": ev.timestamp,
            "user_identity": ev.user_identity,
            "source_ip": ev.source_ip,
            "resource": ev.resource,
        }
        # Include raw identifiers if present
        raw = ev.raw or {}
        if "id" in raw:
            ref["raw_id"] = raw["id"]
        detail = raw.get("detail")
        if not detail and isinstance(raw.get("raw"), dict):
            detail = raw["raw"].get("detail")
        if isinstance(detail, dict):
            if "requestID" in detail:
                ref["aws_request_id"] = detail["requestID"]
            if "arn" in detail:
                ref["finding_arn"] = detail["arn"]
        return ref

    @classmethod
    def _explain_step_correlation(
        cls,
        current_ev: NormalizedSecurityEvent,
        step_idx: int,
        sorted_events: List[NormalizedSecurityEvent],
        relationships: List[EventRelationship],
    ) -> str:
        """Formulate a precise correlation rationale linking this step to the incident."""
        if step_idx == 0:
            # Root / First event in the attack sequence
            actor = current_ev.user_identity if current_ev.user_identity != "unknown" else current_ev.source_ip
            tactic = f" ({current_ev.mitre_tactic})" if current_ev.mitre_tactic else ""
            return f"Initial trigger{tactic}: {current_ev.event_name} initiated by '{actor}' on {current_ev.resource}."

        prev_ev = sorted_events[step_idx - 1]
        delta_sec = int(abs((cls._parse_time(current_ev.timestamp) - cls._parse_time(prev_ev.timestamp)).total_seconds()))
        delta_min = round(delta_sec / 60.0, 1)

        # Look for explicit graph relationship edge
        matching_rels = [
            r for r in relationships
            if (r.target_event_id == current_ev.event_id and r.source_event_id == prev_ev.event_id)
            or (r.source_event_id == current_ev.event_id and r.target_event_id == prev_ev.event_id)
        ]
        if matching_rels:
            return f"Linked to Step {step_idx} after {delta_min}m: {matching_rels[0].reason}."

        # Fallback to shared entity explanations
        if (
            current_ev.user_identity != "unknown"
            and prev_ev.user_identity != "unknown"
            and current_ev.user_identity == prev_ev.user_identity
        ):
            return f"Executed {delta_min}m later under same AWS identity '{current_ev.user_identity}'."

        if (
            current_ev.source_ip != "unknown"
            and prev_ev.source_ip != "unknown"
            and current_ev.source_ip == prev_ev.source_ip
        ):
            return f"Originated {delta_min}m later from same source IP '{current_ev.source_ip}'."

        if (
            current_ev.resource != "unknown"
            and prev_ev.resource != "unknown"
            and current_ev.resource == prev_ev.resource
        ):
            return f"Targeted same affected cloud resource '{current_ev.resource}' ({delta_min}m apart)."

        if current_ev.source == "MLService":
            return f"Behavioral ML anomaly detected during the active incident window ({delta_min}m gap)."

        if current_ev.source == "GuardDuty":
            return f"GuardDuty threat detection corroborating activity within {delta_min}m."

        return f"Correlated with previous activity in incident window ({delta_min}m gap)."

    @classmethod
    def generate_timeline(
        cls,
        incident: Union[SecurityIncident, CorrelatedIncident, Dict[str, Any]],
        relationships: Optional[List[EventRelationship]] = None,
    ) -> AttackTimeline:
        """Construct an AttackTimeline from an incident or correlated cluster."""
        # Unpack incident properties
        if isinstance(incident, SecurityIncident):
            inc_id = incident.incident_id
            title = incident.title
            raw_events = incident.related_events
            rels = relationships or []
        elif isinstance(incident, CorrelatedIncident):
            inc_id = incident.incident_id
            title = incident.title
            raw_events = [e.to_dict(include_raw=True) for e in incident.events]
            rels = incident.relationships
        elif isinstance(incident, dict):
            inc_id = incident.get("incident_id", "INC-UNKNOWN")
            title = incident.get("title", "Security Incident")
            raw_events = incident.get("related_events", incident.get("events", []))
            rels = relationships or []
        else:
            inc_id = "INC-UNKNOWN"
            title = "Security Incident"
            raw_events = []
            rels = []

        # Normalize and sort constituent events chronologically
        norm_events: List[NormalizedSecurityEvent] = []
        for item in raw_events:
            norm_events.append(EventNormalizer.normalize(item))

        norm_events.sort(key=lambda e: e.timestamp)

        if not norm_events:
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            return AttackTimeline(
                incident_id=inc_id,
                incident_title=title,
                start_time=now_iso,
                end_time=now_iso,
                duration_minutes=0.0,
                entries=[],
            )

        start_time = norm_events[0].timestamp
        end_time = norm_events[-1].timestamp
        total_seconds = (cls._parse_time(end_time) - cls._parse_time(start_time)).total_seconds()
        duration_minutes = max(0.0, total_seconds / 60.0)

        entries: List[TimelineEntry] = []
        for idx, ev in enumerate(norm_events):
            time_disp = cls._format_time_display(ev.timestamp)
            corr_exp = cls._explain_step_correlation(ev, idx, norm_events, rels)
            ev_ref = cls._build_event_reference(ev)

            # Generate concise, informative event description
            desc = ev.description
            if not desc or desc == f"{ev.source} event: {ev.event_name}":
                if ev.mitre_tactic:
                    desc = f"{ev.mitre_tactic}: {ev.event_name}"
                else:
                    desc = ev.event_name

            entries.append(
                TimelineEntry(
                    step_number=idx + 1,
                    timestamp=ev.timestamp,
                    time_display=time_disp,
                    event_description=desc,
                    event_source=ev.source,
                    severity=ev.severity,
                    original_event_reference=ev_ref,
                    correlation_explanation=corr_exp,
                    mitre_tactic=ev.mitre_tactic,
                    mitre_technique=ev.mitre_technique,
                )
            )

        return AttackTimeline(
            incident_id=inc_id,
            incident_title=title,
            start_time=start_time,
            end_time=end_time,
            duration_minutes=duration_minutes,
            entries=entries,
        )
