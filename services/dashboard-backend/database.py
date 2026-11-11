"""Database Integration Layer for SecureCloud AI (Phase 6).

Provides persistence for:
- Security incidents
- Incident-event relationships
- Reconstructed attack timeline entries
- Correlated evidence and explanations
- AI-generated attack narratives (Groq)
- Incident lifecycle status and analyst triage audit logs

Supports PostgreSQL (Production / RDS) and SQLite (Local / CI / Testing).
Strictly preserves existing database tables and never destroys data.
"""

from __future__ import annotations

import json
import logging
import os
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Generator, List, Optional, Union

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    desc,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Session,
    relationship,
    sessionmaker,
)

logger = logging.getLogger("securecloud.database")

DEFAULT_DATABASE_URL = "sqlite:///securecloud.db"


def get_database_url() -> str:
    """Retrieve and normalize database connection URL from environment variables."""
    raw_url = os.getenv("DATABASE_URL", "").strip()
    if not raw_url:
        return DEFAULT_DATABASE_URL

    # Normalize Heroku/AWS legacy 'postgres://' to SQLAlchemy 'postgresql://'
    if raw_url.startswith("postgres://"):
        raw_url = "postgresql://" + raw_url[len("postgres://"):]

    return raw_url


# Base Model
class Base(DeclarativeBase):
    pass


# -------------------------------------------------------------
# ORM Models (Table prefix 'sec_' guarantees zero table collision)
# -------------------------------------------------------------

class IncidentModel(Base):
    """Stores security incidents and correlated chain headers."""

    __tablename__ = "sec_incidents"

    incident_id = Column(String(64), primary_key=True, index=True)
    title = Column(String(255), nullable=False)
    severity = Column(String(32), nullable=False, default="MEDIUM", index=True)
    status = Column(String(32), nullable=False, default="OPEN", index=True)
    confidence = Column(Float, nullable=False, default=0.8)
    first_seen = Column(String(64), nullable=False, index=True)
    last_seen = Column(String(64), nullable=False)
    primary_identity = Column(String(128), nullable=True)

    # Serialized JSON collections
    affected_identities_json = Column(Text, nullable=False, default="[]")
    source_ips_json = Column(Text, nullable=False, default="[]")
    affected_resources_json = Column(Text, nullable=False, default="[]")
    correlation_reasons_json = Column(Text, nullable=False, default="[]")
    mitre_tactics_json = Column(Text, nullable=False, default="[]")
    attack_hypothesis = Column(Text, nullable=True)

    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    # Relationships
    events = relationship(
        "IncidentEventModel",
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="IncidentEventModel.id",
    )
    timeline_entries = relationship(
        "TimelineEntryModel",
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="TimelineEntryModel.step_number",
    )
    ai_narratives = relationship(
        "AINarrativeModel",
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="desc(AINarrativeModel.id)",
    )
    analyst_decisions = relationship(
        "AnalystDecisionModel",
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="desc(AnalystDecisionModel.id)",
    )

    def to_dict(self) -> Dict[str, Any]:
        """Convert ORM model to dictionary conforming to API schema."""
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "confidence": self.confidence,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "primary_identity": self.primary_identity,
            "affected_identities": json.loads(self.affected_identities_json or "[]"),
            "source_ips": json.loads(self.source_ips_json or "[]"),
            "affected_resources": json.loads(self.affected_resources_json or "[]"),
            "correlation_reasons": json.loads(self.correlation_reasons_json or "[]"),
            "mitre_tactics": json.loads(self.mitre_tactics_json or "[]"),
            "attack_hypothesis": self.attack_hypothesis,
            "event_count": len(self.events) if self.events else 0,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class IncidentEventModel(Base):
    """Stores incident-to-event relationships and raw evidence references."""

    __tablename__ = "sec_incident_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(64), ForeignKey("sec_incidents.incident_id", ondelete="CASCADE"), nullable=False, index=True)
    event_id = Column(String(128), nullable=False, index=True)
    source = Column(String(64), nullable=False)
    event_name = Column(String(128), nullable=True)
    timestamp = Column(String(64), nullable=False)
    severity = Column(String(32), nullable=True)
    user_identity = Column(String(128), nullable=True)
    source_ip = Column(String(64), nullable=True)
    resource = Column(String(255), nullable=True)
    correlation_role = Column(String(128), nullable=True)
    raw_event_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    incident = relationship("IncidentModel", back_populates="events")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "event_id": self.event_id,
            "source": self.source,
            "event_name": self.event_name,
            "timestamp": self.timestamp,
            "severity": self.severity,
            "user_identity": self.user_identity,
            "source_ip": self.source_ip,
            "resource": self.resource,
            "correlation_role": self.correlation_role,
            "raw_event": json.loads(self.raw_event_json) if self.raw_event_json else {},
        }


class TimelineEntryModel(Base):
    """Stores reconstructed chronological attack timeline entries."""

    __tablename__ = "sec_timeline_entries"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(64), ForeignKey("sec_incidents.incident_id", ondelete="CASCADE"), nullable=False, index=True)
    step_number = Column(Integer, nullable=False)
    timestamp = Column(String(64), nullable=False)
    event_id = Column(String(128), nullable=False)
    event_source = Column(String(64), nullable=False)
    event_description = Column(Text, nullable=False)
    severity = Column(String(32), nullable=False)
    mitre_tactic = Column(String(64), nullable=True)
    mitre_technique = Column(String(64), nullable=True)
    correlation_explanation = Column(Text, nullable=False)
    original_event_reference_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    incident = relationship("IncidentModel", back_populates="timeline_entries")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step_number": self.step_number,
            "timestamp": self.timestamp,
            "event_id": self.event_id,
            "event_source": self.event_source,
            "event_description": self.event_description,
            "severity": self.severity,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "correlation_explanation": self.correlation_explanation,
            "original_event_reference": json.loads(self.original_event_reference_json) if self.original_event_reference_json else {},
        }


class AINarrativeModel(Base):
    """Stores AI-generated attack stories and hypotheses."""

    __tablename__ = "sec_ai_narratives"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(64), ForeignKey("sec_incidents.incident_id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    executive_summary = Column(Text, nullable=False)
    attack_hypothesis = Column(Text, nullable=False)
    confidence = Column(String(32), nullable=False)
    potential_impact = Column(Text, nullable=True)

    # Structured components as JSON
    timeline_explanation_json = Column(Text, nullable=True)
    attack_stages_json = Column(Text, nullable=True)
    mitre_analysis_json = Column(Text, nullable=True)
    recommended_steps_json = Column(Text, nullable=True)
    limitations_json = Column(Text, nullable=True)
    metadata_json = Column(Text, nullable=True)

    model = Column(String(128), nullable=True)
    provider = Column(String(64), nullable=True, default="Groq")
    generated_at = Column(String(64), nullable=True)
    is_ai_generated = Column(Boolean, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    incident = relationship("IncidentModel", back_populates="ai_narratives")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "executive_summary": self.executive_summary,
            "attack_hypothesis": self.attack_hypothesis,
            "confidence": self.confidence,
            "potential_impact": self.potential_impact,
            "timeline_explanation": json.loads(self.timeline_explanation_json or "[]"),
            "attack_stages": json.loads(self.attack_stages_json or "[]"),
            "mitre_analysis": json.loads(self.mitre_analysis_json or "[]"),
            "recommended_investigation_steps": json.loads(self.recommended_steps_json or "[]"),
            "limitations": json.loads(self.limitations_json or "[]"),
            "metadata": json.loads(self.metadata_json or "{}"),
            "is_ai_generated": self.is_ai_generated,
        }


class AnalystDecisionModel(Base):
    """Stores analyst triage audit trail and status change decisions."""

    __tablename__ = "sec_analyst_decisions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(64), ForeignKey("sec_incidents.incident_id", ondelete="CASCADE"), nullable=False, index=True)
    previous_status = Column(String(32), nullable=True)
    new_status = Column(String(32), nullable=False)
    note = Column(Text, nullable=True)
    analyst_id = Column(String(128), default="security-analyst")
    timestamp = Column(String(64), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    incident = relationship("IncidentModel", back_populates="analyst_decisions")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "previous_status": self.previous_status,
            "new_status": self.new_status,
            "note": self.note,
            "analyst_id": self.analyst_id,
            "timestamp": self.timestamp,
        }


# -------------------------------------------------------------
# Database Engine & Session Factory
# -------------------------------------------------------------

class DatabaseManager:
    """Manages database connection pool, session lifecycle, and schema initialization."""

    def __init__(self, db_url: Optional[str] = None) -> None:
        self.db_url = db_url or get_database_url()
        connect_args = {}
        if self.db_url.startswith("sqlite"):
            connect_args["check_same_thread"] = False

        self.engine = create_engine(
            self.db_url,
            connect_args=connect_args,
            pool_pre_ping=True,
            echo=False,
        )
        self.SessionFactory = sessionmaker(
            autocommit=False,
            autoflush=False,
            bind=self.engine,
        )
        self.init_db()

    def init_db(self) -> None:
        """Safely create tables if they do not exist. Never drops existing tables."""
        try:
            Base.metadata.create_all(bind=self.engine)
            logger.info("Database schema verified/initialized successfully on %s", self.db_url)
        except Exception as e:
            logger.error("Failed to initialize database schema: %s", e)
            raise

    @contextmanager
    def session_scope(self) -> Generator[Session, None, None]:
        """Provide a transactional scope around a series of operations."""
        session = self.SessionFactory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()


# Singleton instance
_db_manager: Optional[DatabaseManager] = None


def get_db_manager(url: Optional[str] = None) -> DatabaseManager:
    """Return singleton database manager or create a new one for specified url."""
    global _db_manager
    if url is not None:
        return DatabaseManager(db_url=url)
    if _db_manager is None:
        _db_manager = DatabaseManager()
    return _db_manager


# -------------------------------------------------------------
# Incident Database Repository
# -------------------------------------------------------------

def _extract_field(obj: Any, key: str, default: Any = None) -> Any:
    """Safely extract field from dict or object/BaseModel."""
    if isinstance(obj, dict):
        return obj.get(key, default)
    val = getattr(obj, key, default)
    return val if val is not None else default


def _to_plain_dict(obj: Any) -> Dict[str, Any]:
    """Convert arbitrary object/Pydantic model/dict to a plain dictionary."""
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "model_dump"):
        return obj.model_dump()
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    if hasattr(obj, "__dict__"):
        return obj.__dict__
    return {}


def _json_dumps(obj: Any) -> str:
    """Serialize object to JSON safely converting datetimes and other types."""
    return json.dumps(obj, default=str)


class IncidentRepository:
    """High-level persistence operations for security incidents, timelines, and narratives."""

    def __init__(self, db_manager: Optional[DatabaseManager] = None) -> None:
        self.manager = db_manager or get_db_manager()

    def save_incident(
        self,
        incident_data: Any,
        timeline_entries: Optional[List[Dict[str, Any]]] = None,
    ) -> IncidentModel:
        """Persist or update an incident and its related event evidence and timeline."""
        with self.manager.session_scope() as session:
            inc_id = _extract_field(incident_data, "incident_id")
            title = _extract_field(incident_data, "title", f"Incident {inc_id}")
            severity = _extract_field(incident_data, "severity", "MEDIUM")
            status = _extract_field(incident_data, "status", "OPEN")
            if hasattr(status, "value"):
                status = status.value
            confidence = float(_extract_field(incident_data, "confidence", 0.8) or 0.8)
            first_seen = _extract_field(incident_data, "first_seen", "")
            last_seen = _extract_field(incident_data, "last_seen", "")
            primary_id = _extract_field(incident_data, "primary_identity", None)
            hypothesis = _extract_field(incident_data, "attack_hypothesis", "")

            # Collections
            aff_ids = _extract_field(incident_data, "affected_identities", []) or []
            src_ips = _extract_field(incident_data, "source_ips", []) or []
            aff_res = _extract_field(incident_data, "affected_resources", []) or []
            reasons = _extract_field(incident_data, "correlation_reasons", []) or []
            mitre = _extract_field(incident_data, "mitre_tactics", []) or []

            # Check existing
            inc = session.get(IncidentModel, inc_id)
            if not inc:
                inc = IncidentModel(
                    incident_id=inc_id,
                    title=title,
                    severity=str(severity),
                    status=str(status),
                    confidence=confidence,
                    first_seen=str(first_seen),
                    last_seen=str(last_seen),
                    primary_identity=primary_id,
                    affected_identities_json=_json_dumps(list(aff_ids)),
                    source_ips_json=_json_dumps(list(src_ips)),
                    affected_resources_json=_json_dumps(list(aff_res)),
                    correlation_reasons_json=_json_dumps(list(reasons)),
                    mitre_tactics_json=_json_dumps(list(mitre)),
                    attack_hypothesis=hypothesis,
                )
                session.add(inc)
                session.flush()
            else:
                inc.title = title
                inc.severity = str(severity)
                inc.confidence = confidence
                inc.last_seen = str(last_seen)
                inc.primary_identity = primary_id
                inc.affected_identities_json = _json_dumps(list(aff_ids))
                inc.source_ips_json = _json_dumps(list(src_ips))
                inc.affected_resources_json = _json_dumps(list(aff_res))
                inc.correlation_reasons_json = _json_dumps(list(reasons))
                inc.mitre_tactics_json = _json_dumps(list(mitre))
                inc.attack_hypothesis = hypothesis

            # Store related events
            related_events = _extract_field(incident_data, "related_events", []) or []
            existing_event_ids = {e.event_id for e in inc.events}
            for raw_ev in related_events:
                ev_dict = _to_plain_dict(raw_ev)
                eid = ev_dict.get("id") or ev_dict.get("event_id") or "UNKNOWN_EVT"
                if eid not in existing_event_ids:
                    evt_model = IncidentEventModel(
                        incident_id=inc_id,
                        event_id=eid,
                        source=ev_dict.get("source") or "unknown",
                        event_name=ev_dict.get("event_name") or ev_dict.get("type") or "",
                        timestamp=str(ev_dict.get("time") or ev_dict.get("timestamp") or ""),
                        severity=str(ev_dict.get("severity") or ""),
                        user_identity=ev_dict.get("user_identity"),
                        source_ip=ev_dict.get("source_ip"),
                        resource=ev_dict.get("resource"),
                        correlation_role=ev_dict.get("role") or ev_dict.get("correlation_reason"),
                        raw_event_json=_json_dumps(ev_dict),
                    )
                    session.add(evt_model)
                    existing_event_ids.add(eid)

            # Store timeline entries if provided
            if timeline_entries:
                session.query(TimelineEntryModel).filter_by(incident_id=inc_id).delete()
                for raw_step in timeline_entries:
                    step = _to_plain_dict(raw_step)
                    tl_model = TimelineEntryModel(
                        incident_id=inc_id,
                        step_number=int(step.get("step_number", 1)),
                        timestamp=str(step.get("timestamp") or ""),
                        event_id=str(step.get("event_id") or ""),
                        event_source=str(step.get("event_source") or "unknown"),
                        event_description=str(step.get("event_description") or ""),
                        severity=str(step.get("severity") or "LOW"),
                        mitre_tactic=step.get("mitre_tactic"),
                        mitre_technique=step.get("mitre_technique"),
                        correlation_explanation=str(step.get("correlation_explanation") or ""),
                        original_event_reference_json=_json_dumps(step.get("original_event_reference", {})),
                    )
                    session.add(tl_model)

            session.flush()
            return inc

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve full incident details including events and timeline."""
        with self.manager.session_scope() as session:
            inc = session.get(IncidentModel, incident_id)
            if not inc:
                return None
            res = inc.to_dict()
            res["events"] = [e.to_dict() for e in inc.events]
            res["timeline"] = [t.to_dict() for t in inc.timeline_entries]
            res["latest_ai_story"] = inc.ai_narratives[0].to_dict() if inc.ai_narratives else None
            return res

    def list_incidents(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        """List all incidents with optional status filter."""
        with self.manager.session_scope() as session:
            query = session.query(IncidentModel)
            if status:
                query = query.filter(IncidentModel.status == status.upper())
            incidents = query.order_by(desc(IncidentModel.created_at)).all()
            return [i.to_dict() for i in incidents]

    def list_incidents_paginated(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        identity: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
    ) -> Dict[str, Any]:
        """List incidents with filtering by status, severity, identity, and pagination."""
        with self.manager.session_scope() as session:
            query = session.query(IncidentModel)
            if status:
                query = query.filter(IncidentModel.status == status.upper())
            if severity:
                query = query.filter(IncidentModel.severity == severity.upper())
            if identity:
                query = query.filter(
                    (IncidentModel.primary_identity == identity)
                    | (IncidentModel.affected_identities_json.like(f"%{identity}%"))
                )

            total = query.count()
            incidents = (
                query.order_by(desc(IncidentModel.created_at))
                .offset(offset)
                .limit(limit)
                .all()
            )
            items = [i.to_dict() for i in incidents]
            return {
                "items": items,
                "total": total,
                "limit": limit,
                "offset": offset,
                "has_more": (offset + len(items)) < total,
            }

    def get_timeline(
        self,
        incident_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> Optional[Dict[str, Any]]:
        """Retrieve paginated chronological timeline steps for an incident."""
        with self.manager.session_scope() as session:
            inc = session.get(IncidentModel, incident_id)
            if not inc:
                return None
            total_steps = session.query(TimelineEntryModel).filter_by(incident_id=incident_id).count()
            steps = (
                session.query(TimelineEntryModel)
                .filter_by(incident_id=incident_id)
                .order_by(TimelineEntryModel.step_number)
                .offset(offset)
                .limit(limit)
                .all()
            )
            return {
                "incident_id": incident_id,
                "total_steps": total_steps,
                "limit": limit,
                "offset": offset,
                "timeline": [s.to_dict() for s in steps],
            }

    def update_incident_status(
        self,
        incident_id: str,
        new_status: str,
        note: str = "",
        analyst_id: str = "security-analyst",
    ) -> Optional[Dict[str, Any]]:
        """Update incident status and append an audit decision log."""
        with self.manager.session_scope() as session:
            inc = session.get(IncidentModel, incident_id)
            if not inc:
                return None
            prev_status = inc.status
            inc.status = new_status.upper()

            # Record analyst decision
            decision = AnalystDecisionModel(
                incident_id=incident_id,
                previous_status=prev_status,
                new_status=new_status.upper(),
                note=note,
                analyst_id=analyst_id,
                timestamp=datetime.now(timezone.utc).isoformat(),
            )
            session.add(decision)
            session.flush()
            return inc.to_dict()

    def save_ai_narrative(
        self,
        incident_id: str,
        story_data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Store an AI-generated attack story."""
        with self.manager.session_scope() as session:
            meta = story_data.get("metadata", {})
            narrative = AINarrativeModel(
                incident_id=incident_id,
                title=story_data.get("title", f"AI Story for {incident_id}"),
                executive_summary=story_data.get("executive_summary", ""),
                attack_hypothesis=story_data.get("attack_hypothesis", ""),
                confidence=str(story_data.get("confidence", "medium")),
                potential_impact=story_data.get("potential_impact", ""),
                timeline_explanation_json=_json_dumps(story_data.get("timeline_explanation", [])),
                attack_stages_json=_json_dumps(story_data.get("attack_stages", [])),
                mitre_analysis_json=_json_dumps(story_data.get("mitre_analysis", [])),
                recommended_steps_json=_json_dumps(story_data.get("recommended_investigation_steps", [])),
                limitations_json=_json_dumps(story_data.get("limitations", [])),
                metadata_json=_json_dumps(meta),
                model=meta.get("model", "qwen/qwen3.8-27b"),
                provider=meta.get("provider", "Groq"),
                generated_at=meta.get("generated_at", datetime.now(timezone.utc).isoformat()),
                is_ai_generated=bool(story_data.get("is_ai_generated", True)),
            )
            session.add(narrative)
            session.flush()
            return narrative.to_dict()

    def get_latest_ai_narrative(self, incident_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve latest saved AI narrative for an incident."""
        with self.manager.session_scope() as session:
            narrative = (
                session.query(AINarrativeModel)
                .filter_by(incident_id=incident_id)
                .order_by(desc(AINarrativeModel.id))
                .first()
            )
            return narrative.to_dict() if narrative else None

    def get_analyst_audit_trail(self, incident_id: str) -> List[Dict[str, Any]]:
        """Retrieve chronological history of analyst decisions for an incident."""
        with self.manager.session_scope() as session:
            decisions = (
                session.query(AnalystDecisionModel)
                .filter_by(incident_id=incident_id)
                .order_by(AnalystDecisionModel.id)
                .all()
            )
            return [d.to_dict() for d in decisions]
