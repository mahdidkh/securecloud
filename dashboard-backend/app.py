"""SecureCloud dashboard backend with AI Attack Storytelling & Chain Reconstruction.

Reads the security events stored by the collector in S3, groups them in 5-minute windows,
asks the private ML service to score each window, reconstructs multi-stage attack chains,
synthesizes 7-question investigation stories, and serves the results to the dashboard.
"""

import json
import os
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import boto3
import httpx
import logging
from fastapi import FastAPI, HTTPException, Depends, Query, Path, Body, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

logger = logging.getLogger("securecloud.backend")

_app_dir = os.path.dirname(os.path.abspath(__file__))
if _app_dir not in sys.path:
    sys.path.insert(0, _app_dir)

from auth import User, get_current_user, get_optional_user, require_role
from incident_builder import IncidentBuilder, IncidentStatus, SecurityIncident
from normalization import EventNormalizer, NormalizedSecurityEvent
from database import IncidentRepository
from services.attack_story_generator import AttackStoryGenerator
from services.groq_provider import GroqConfigurationError, GroqProviderError
from storyteller import AttackStory, AttackStoryteller
from timeline_generator import AttackTimelineGenerator

EVENTS_BUCKET = os.getenv("EVENTS_BUCKET", "")
ML_URL = os.getenv("ML_URL", "")
REGION = os.getenv("AWS_REGION", "us-east-1")
WINDOW_MINUTES = int(os.getenv("WINDOW_MINUTES", "5"))
LOOKBACK_HOURS = int(os.getenv("LOOKBACK_HOURS", "6"))
MAX_EVENTS = int(os.getenv("MAX_EVENTS", "400"))
CACHE_SECONDS = int(os.getenv("CACHE_SECONDS", "10"))
SG_EVENTS = {
    "AuthorizeSecurityGroupIngress",
    "RevokeSecurityGroupIngress",
    "CreateSecurityGroup",
    "DeleteSecurityGroup",
}

app = FastAPI(title="SecureCloud dashboard backend")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
_cache = {"t": 0.0, "events": []}
_builder = IncidentBuilder()
_repo = IncidentRepository()


def _s3():
    return boto3.client("s3", region_name=REGION)


def _parse_time(value):
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def load_events():
    """Return recent events stored by collector with rich entity metadata preserved."""
    if not EVENTS_BUCKET:
        return _cache["events"]
    if time.time() - _cache["t"] < CACHE_SECONDS:
        return _cache["events"]
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=LOOKBACK_HOURS)
    s3, keys = _s3(), []
    days = {now.date(), cutoff.date()}
    for day in sorted(days):
        prefix = f"raw/{day:%Y/%m/%d}/"
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=EVENTS_BUCKET, Prefix=prefix):
            for o in page.get("Contents", []):
                if o["LastModified"] >= cutoff:
                    keys.append((o["LastModified"], o["Key"]))
    keys.sort(reverse=True)
    events = []
    for _, key in keys[:MAX_EVENTS]:
        try:
            rec = json.loads(s3.get_object(Bucket=EVENTS_BUCKET, Key=key)["Body"].read())
        except Exception:
            continue
        t = _parse_time(rec.get("time"))
        if t is None:
            continue
        sev = rec.get("severity")
        events.append({
            "time": t,
            "source": rec.get("source") or "unknown",
            "type": rec.get("type") or "",
            "event_name": rec.get("event_name") or "",
            "severity": float(sev) if isinstance(sev, (int, float)) else None,
            "id": rec.get("id"),
            "detail": rec.get("detail", {}),
            "user_identity": rec.get("user_identity"),
            "source_ip": rec.get("source_ip"),
            "resource": rec.get("resource"),
            "raw": rec,
        })
    events.sort(key=lambda e: e["time"], reverse=True)
    _cache.update(t=time.time(), events=events)
    return events


def build_windows(events):
    size = WINDOW_MINUTES * 60
    buckets = {}
    for e in events:
        start = int(e["time"].timestamp()) // size * size
        buckets.setdefault(start, []).append(e)
    windows = []
    for start, evs in sorted(buckets.items()):
        sev = [e["severity"] for e in evs if e["source"] == "aws.guardduty" and e["severity"] is not None]
        windows.append({
            "start": datetime.fromtimestamp(start, timezone.utc).isoformat(),
            "features": {
                "event_count": len(evs),
                "guardduty_count": sum(1 for e in evs if e["source"] == "aws.guardduty"),
                "max_severity": max(sev) if sev else 0.0,
                "mean_severity": round(sum(sev) / len(sev), 2) if sev else 0.0,
                "sg_change_count": sum(1 for e in evs if e["event_name"] in SG_EVENTS),
                "distinct_event_types": len({e["event_name"] or e["type"] for e in evs}),
            },
        })
    return windows


def score(windows):
    if not windows:
        return windows, None
    try:
        r = httpx.post(
            ML_URL.rstrip("/") + "/score/batch",
            timeout=10,
            json={"windows": [w["features"] for w in windows]},
        )
        r.raise_for_status()
        data = r.json()
        for w, res in zip(windows, data["results"]):
            w["ml"] = res
        return windows, data.get("model_version")
    except Exception as exc:
        for w in windows:
            w["ml"] = None
        return windows, "ML service unreachable: %s" % type(exc).__name__


def sync_incidents() -> List[SecurityIncident]:
    """Ingest current S3 events and ML anomalies into the incident correlation engine."""
    evs = load_events()
    ws, _ = score(build_windows(evs))

    norm_events = EventNormalizer.normalize_batch(evs)

    # Ingest ML anomalies from scored windows
    for w in ws:
        ml = w.get("ml")
        if ml and ml.get("is_anomaly"):
            ml_event = EventNormalizer.normalize({
                "source": "ml.anomaly",
                "window_start": w["start"],
                "risk": ml.get("risk", 0.7),
                "anomaly_score": ml.get("anomaly_score", 0.5),
                "reasons": ml.get("reasons", ["Behavioral deviation"]),
                "is_anomaly": True,
            })
            norm_events.append(ml_event)

    incidents = _builder.ingest_events(norm_events)
    # Persist incidents, event relationships, and timelines to database
    for inc in incidents:
        try:
            tl = AttackTimelineGenerator.generate_timeline(inc)
            _repo.save_incident(inc, tl.to_dict().get("timeline", []))
        except Exception as err:
            logger.warning(f"Database sync warning for incident {inc.incident_id}: {err}")

    return incidents


# -------------------------------------------------------------
# Existing API Endpoints (100% Backwards Compatible)
# -------------------------------------------------------------

@app.get("/dashboard-api/health")
def health():
    return {"status": "ok"}


@app.get("/dashboard-api/events")
def events(limit: int = 50):
    limit = max(1, min(limit, 200))
    return [
        {
            "time": e["time"].isoformat(),
            "source": e["source"],
            "type": e["type"],
            "event_name": e["event_name"],
            "severity": e["severity"],
        }
        for e in load_events()[:limit]
    ]


@app.get("/dashboard-api/windows")
def windows():
    ws, version = score(build_windows(load_events()))
    return {"model_version": version, "window_minutes": WINDOW_MINUTES, "windows": list(reversed(ws))}


@app.get("/dashboard-api/summary")
def summary():
    evs = load_events()
    ws, version = score(build_windows(evs))
    anomalies = [w for w in ws if w.get("ml") and w["ml"]["is_anomaly"]]
    incidents = _builder.get_all_incidents()

    return {
        "events_total": len(evs),
        "lookback_hours": LOOKBACK_HOURS,
        "by_source": dict(Counter(e["source"] for e in evs)),
        "windows_total": len(ws),
        "anomalous_windows": len(anomalies),
        "max_risk": max([w["ml"]["risk"] for w in ws if w.get("ml")], default=0),
        "model_version": version,
        "last_event": evs[0]["time"].isoformat() if evs else None,
        # Enriched security metrics
        "incidents_total": len(incidents),
        "open_incidents": len([i for i in incidents if i.status == IncidentStatus.OPEN]),
    }


# -------------------------------------------------------------
# AI Attack Storytelling & Incident APIs
# -------------------------------------------------------------

class StatusUpdateRequest(BaseModel):
    status: str = Field(description="OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE")
    note: Optional[str] = Field(default="", description="Analyst triage or remediation note")


StatusUpdateRequest.model_rebuild()


@app.get("/dashboard-api/incidents")
def list_incidents(status: Optional[str] = None):
    """List reconstructed attack chain incidents from database."""
    sync_incidents()
    try:
        db_incidents = _repo.list_incidents(status=status)
        if db_incidents:
            return db_incidents
    except Exception as e:
        logger.warning(f"Database query failed, falling back to memory: {e}")
    incidents = _builder.get_all_incidents(status=status)
    return [i.to_dict() for i in incidents]


def _get_security_incident(incident_id: str) -> Optional[SecurityIncident]:
    """Retrieve security incident from builder memory, or sync, or reconstruct from database."""
    inc = _builder.get_incident(incident_id)
    if inc:
        return inc
    sync_incidents()
    inc = _builder.get_incident(incident_id)
    if inc:
        return inc
    try:
        db_inc = _repo.get_incident(incident_id)
        if db_inc:
            events = [e.get("raw_event") or e for e in db_inc.get("events", [])]
            status_val = db_inc.get("status", "OPEN")
            try:
                status_enum = IncidentStatus(status_val)
            except Exception:
                status_enum = IncidentStatus.OPEN
            reconstructed = SecurityIncident(
                incident_id=db_inc["incident_id"],
                title=db_inc.get("title", f"Incident {incident_id}"),
                severity=db_inc.get("severity", "MEDIUM"),
                status=status_enum,
                confidence=float(db_inc.get("confidence", 0.8)),
                first_seen=db_inc.get("first_seen", ""),
                last_seen=db_inc.get("last_seen", ""),
                affected_identities=db_inc.get("affected_identities", []),
                affected_resources=db_inc.get("affected_resources", []),
                source_ips=db_inc.get("source_ips", []),
                related_events=events,
                correlation_reasons=db_inc.get("correlation_reasons", []),
                attack_hypothesis=db_inc.get("attack_hypothesis", ""),
                mitre_tactics=db_inc.get("mitre_tactics", []),
            )
            _builder._incidents[incident_id] = reconstructed
            return reconstructed
    except Exception as err:
        logger.warning(f"Error fetching incident {incident_id} from repo: {err}")
    return None


@app.get("/dashboard-api/incidents/{incident_id}")
def get_incident_story(incident_id: str):
    """Retrieve detailed AI Attack Story answering the 7 core questions with full timeline and evidence."""
    inc = _get_security_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")

    story = AttackStoryteller.generate_story(inc)
    res = story.to_dict()
    res["incident_overview"] = inc.to_dict()
    res["related_events"] = inc.related_events
    if incident_id in _ai_stories:
        res["latest_ai_story"] = _ai_stories[incident_id]
    else:
        try:
            db_story = _repo.get_latest_ai_narrative(incident_id)
            if db_story:
                res["latest_ai_story"] = db_story
        except Exception:
            pass
    return res


@app.get("/dashboard-api/incidents/{incident_id}/details")
def get_incident_full_details(incident_id: str):
    """Retrieve complete incident investigation package including overview, story, timeline, evidence, and audit trail."""
    inc = _get_security_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")

    story = AttackStoryteller.generate_story(inc)
    tl = AttackTimelineGenerator.generate_timeline(inc)
    ai_story = _ai_stories.get(incident_id)
    if not ai_story:
        try:
            ai_story = _repo.get_latest_ai_narrative(incident_id)
        except Exception:
            pass
    trail = []
    try:
        trail = _repo.get_analyst_audit_trail(incident_id)
    except Exception:
        pass

    return {
        "incident": inc.to_dict(),
        "story": story.to_dict(),
        "timeline": tl.to_dict(),
        "related_events": inc.related_events,
        "ai_story": ai_story,
        "audit_trail": trail,
    }


_ai_stories: Dict[str, Dict[str, Any]] = {}


@app.post("/dashboard-api/incidents/{incident_id}/ai-story")
@app.get("/dashboard-api/incidents/{incident_id}/ai-story")
@app.post("/dashboard-api/incidents/{incident_id}/generate-story")
@app.post("/api/incidents/{incident_id}/ai-story")
@app.get("/api/incidents/{incident_id}/ai-story")
@app.post("/api/incidents/{incident_id}/generate-story")
def generate_incident_ai_story(incident_id: str, force_refresh: bool = False, fallback: bool = True):
    """Generate or retrieve AI-powered Attack Story using Groq with database persistence."""
    inc = _get_security_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")

    if not force_refresh:
        if incident_id in _ai_stories:
            return _ai_stories[incident_id]
        try:
            db_story = _repo.get_latest_ai_narrative(incident_id)
            if db_story:
                _ai_stories[incident_id] = db_story
                return db_story
        except Exception as err:
            logger.warning(f"Failed to retrieve AI story from database: {err}")

    try:
        generator = AttackStoryGenerator()
        ai_story = generator.generate_story(inc)
        story_dict = ai_story.to_dict()
        story_dict["is_ai_generated"] = True
        _ai_stories[incident_id] = story_dict
        try:
            _repo.save_ai_narrative(incident_id, story_dict)
        except Exception as err:
            logger.warning(f"Failed to persist AI narrative to database: {err}")
        return story_dict
    except (GroqConfigurationError, GroqProviderError) as e:
        logger.warning(f"Groq AI storytelling unavailable for incident {incident_id}: {e}")
        if fallback:
            deterministic_story = AttackStoryteller.generate_story(inc).to_dict()
            deterministic_story["is_ai_generated"] = False
            deterministic_story["ai_fallback_notice"] = {
                "status": "fallback",
                "message": f"Groq AI service unavailable: {str(e)}",
                "fallback_mode": "deterministic_timeline",
            }
            return deterministic_story
        raise HTTPException(status_code=503, detail=f"Groq AI service unavailable: {str(e)}")
    except Exception as e:
        logger.error(f"Unexpected error in AI story generator: {e}", exc_info=True)
        if fallback:
            deterministic_story = AttackStoryteller.generate_story(inc).to_dict()
            deterministic_story["is_ai_generated"] = False
            deterministic_story["ai_fallback_notice"] = {
                "status": "fallback",
                "message": f"Groq AI storytelling error: {str(e)}",
                "fallback_mode": "deterministic_timeline",
            }
            return deterministic_story
        raise HTTPException(status_code=500, detail=str(e))


@app.patch("/dashboard-api/incidents/{incident_id}/status")
def update_incident_status(incident_id: str, req: StatusUpdateRequest):
    """Update analyst workflow state for an incident with persistent audit logging."""
    inc = _get_security_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    updated_inc = _builder.update_incident_status(incident_id, req.status, req.note)
    try:
        _repo.update_incident_status(incident_id, req.status, req.note)
    except Exception as e:
        logger.warning(f"Failed to persist analyst decision to database: {e}")
    return updated_inc.to_dict() if updated_inc else inc.to_dict()


@app.get("/dashboard-api/incidents/{incident_id}/audit-trail")
def get_incident_audit_trail(incident_id: str):
    """Retrieve history of analyst triage decisions and workflow state changes."""
    inc = _get_security_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    try:
        return _repo.get_analyst_audit_trail(incident_id)
    except Exception as e:
        logger.error(f"Failed to fetch audit trail: {e}")
        return []


# =============================================================
# RESTful Security Operations APIs (/api/incidents)
# Protected with RBAC, Validation, Pagination, and Audit Trails
# =============================================================

class IncidentStatusUpdateRequest(BaseModel):
    """Payload for updating incident triage state."""

    status: str = Field(description="OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE")
    note: Optional[str] = Field(default="", max_length=1000, description="Analyst triage justification")
    analyst_id: Optional[str] = Field(default=None, description="Optional analyst identifier")

    @field_validator("status", mode="before")
    @classmethod
    def validate_status(cls, v: Any) -> str:
        s = str(v).upper().strip()
        valid = {"OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"}
        if s not in valid:
            raise ValueError(f"Invalid status '{s}'. Must be one of: {sorted(valid)}")
        return s


class IncidentAnalysisRequest(BaseModel):
    """Payload for on-demand correlation analysis or AI synthesis."""

    incident_id: Optional[str] = Field(default=None, description="Specific incident ID to analyze")
    force_refresh: bool = Field(default=False, description="Bypass cache and force re-analysis")
    lookback_hours: Optional[int] = Field(default=None, ge=1, le=72, description="Telemetry lookback window in hours")


@app.get("/api/incidents")
def api_list_incidents(
    limit: int = Query(20, ge=1, le=100, description="Page limit"),
    offset: int = Query(0, ge=0, description="Page offset"),
    status: Optional[str] = Query(None, description="Filter by status: OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE"),
    severity: Optional[str] = Query(None, description="Filter by severity: LOW, MEDIUM, HIGH, CRITICAL"),
    identity: Optional[str] = Query(None, description="Filter by affected IAM user identity"),
    current_user: User = Depends(require_role(["viewer", "analyst", "admin"])),
):
    """List reconstructed attack chain incidents with pagination and authorization."""
    sync_incidents()
    logger.info("User '%s' (role: %s) listing incidents (status=%s, limit=%s, offset=%s)",
                current_user.username, current_user.role, status, limit, offset)
    return _repo.list_incidents_paginated(
        status=status,
        severity=severity,
        identity=identity,
        limit=limit,
        offset=offset,
    )


@app.get("/api/incidents/{incident_id}")
def api_get_incident(
    incident_id: str = Path(..., min_length=3, max_length=64, description="Unique incident identifier"),
    current_user: User = Depends(require_role(["viewer", "analyst", "admin"])),
):
    """Retrieve details of a specific security incident."""
    inc = _repo.get_incident(incident_id)
    if not inc:
        sync_incidents()
        inc = _repo.get_incident(incident_id)
    if not inc:
        logger.warning("Incident '%s' requested by '%s' not found", incident_id, current_user.username)
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")

    logger.info("User '%s' retrieved incident '%s'", current_user.username, incident_id)
    return inc


@app.get("/api/incidents/{incident_id}/timeline")
def api_get_incident_timeline(
    incident_id: str = Path(..., min_length=3, max_length=64, description="Unique incident identifier"),
    limit: int = Query(50, ge=1, le=200, description="Max timeline steps"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    current_user: User = Depends(require_role(["viewer", "analyst", "admin"])),
):
    """Retrieve chronological attack timeline steps for an incident."""
    timeline_res = _repo.get_timeline(incident_id, limit=limit, offset=offset)
    if not timeline_res:
        sync_incidents()
        timeline_res = _repo.get_timeline(incident_id, limit=limit, offset=offset)
    if not timeline_res:
        logger.warning("Timeline for incident '%s' requested by '%s' not found", incident_id, current_user.username)
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")

    logger.info("User '%s' retrieved timeline for incident '%s' (%d steps)",
                current_user.username, incident_id, len(timeline_res.get("timeline", [])))
    return timeline_res


@app.get("/api/incidents/{incident_id}/story")
def api_get_incident_story(
    incident_id: str = Path(..., min_length=3, max_length=64, description="Unique incident identifier"),
    include_ai: bool = Query(True, description="Whether to include Groq AI-generated synthesis"),
    current_user: User = Depends(require_role(["viewer", "analyst", "admin"])),
):
    """Retrieve full investigation narrative answering the 7 core questions."""
    inc = _get_security_incident(incident_id)
    if not inc:
        logger.warning("Story for incident '%s' requested by '%s' not found", incident_id, current_user.username)
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")

    story = AttackStoryteller.generate_story(inc).to_dict()

    if include_ai:
        db_ai = _repo.get_latest_ai_narrative(incident_id) or _ai_stories.get(incident_id)
        if db_ai:
            story["ai_narrative"] = db_ai

    logger.info("User '%s' retrieved story for incident '%s'", current_user.username, incident_id)
    return story


@app.post("/api/incidents/{incident_id}/status")
def api_update_incident_status(
    incident_id: str = Path(..., min_length=3, max_length=64, description="Unique incident identifier"),
    req: IncidentStatusUpdateRequest = ...,
    current_user: User = Depends(require_role(["analyst", "admin"])),
):
    """Update incident status with RBAC enforcement and immutable audit logging."""
    inc = _get_security_incident(incident_id)
    if not inc:
        logger.warning("Status update on unknown incident '%s' by '%s'", incident_id, current_user.username)
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")

    analyst_name = req.analyst_id or current_user.username
    updated_builder = _builder.update_incident_status(incident_id, req.status, req.note)
    updated_db = _repo.update_incident_status(incident_id, req.status, req.note, analyst_id=analyst_name)

    logger.info(
        "Incident '%s' status updated to '%s' by '%s' (note: '%s')",
        incident_id, req.status, analyst_name, req.note,
    )
    return updated_db or (updated_builder.to_dict() if updated_builder else {})


@app.post("/api/incidents/analyze")
def api_analyze_incidents(
    req: IncidentAnalysisRequest = Body(default_factory=IncidentAnalysisRequest),
    current_user: User = Depends(require_role(["analyst", "admin"])),
):
    """Trigger security telemetry correlation sync or synthesize AI Attack Story."""
    logger.info("User '%s' triggered incident analysis (incident_id=%s, force_refresh=%s)",
                current_user.username, req.incident_id, req.force_refresh)

    if req.incident_id:
        return generate_incident_ai_story(req.incident_id, force_refresh=req.force_refresh, fallback=True)

    evs = load_events()
    incidents = sync_incidents()

    return {
        "status": "completed",
        "events_analyzed": len(evs),
        "incidents_detected": len(incidents),
        "open_incidents": len([i for i in incidents if i.status == IncidentStatus.OPEN]),
        "analyzed_by": current_user.username,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "incidents": [i.to_dict() for i in incidents],
    }


# Mount frontend static files for seamless local testing
_frontend_dir = os.path.join(_app_dir, "..", "dashboard-frontend")
if os.path.isdir(_frontend_dir):
    app.mount("/dashboard", StaticFiles(directory=_frontend_dir, html=True), name="dashboard")

