"""Phase 8 - Frontend Integration & Attack Investigation Interface Tests.

Validates:
1. Presence and structural integrity of the Attack Investigation interface in dashboard-frontend/index.html:
   - Incident overview
   - Incident severity and confidence
   - Chronological attack timeline
   - Correlated events
   - AI-generated attack story
   - Evidence viewer
   - Investigation recommendations
   - Incident status management
2. Design requirements:
   - Clear severity indicators
   - Interactive timeline
   - Expandable event details
   - Unrelated dashboard pages intact (KPI metrics, 5-minute risk windows, latest events)
3. Backend endpoints supporting the investigation interface:
   - GET /dashboard-api/incidents
   - GET /dashboard-api/incidents/{id}
   - GET /dashboard-api/incidents/{id}/details
   - PATCH /dashboard-api/incidents/{id}/status
   - GET /dashboard-api/incidents/{id}/audit-trail
"""

import json
import os
import re
import sys
import pytest
from fastapi.testclient import TestClient

# Ensure dashboard-backend is in sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dashboard-backend"))

from app import app, _builder, _repo
from database import DatabaseManager, IncidentRepository
from incident_builder import IncidentBuilder, IncidentStatus
from normalization import EventNormalizer


@pytest.fixture
def frontend_html():
    html_path = os.path.join(os.path.dirname(__file__), "..", "dashboard-frontend", "index.html")
    with open(html_path, "r", encoding="utf-8") as f:
        return f.read()


@pytest.fixture
def client():
    return TestClient(app)


def test_frontend_html_contains_eight_required_components(frontend_html):
    """Verify index.html contains all 8 required attack investigation sections."""
    # 1. Incident Overview
    assert "inv-hero-container" in frontend_html
    assert "Incident Attack Hypothesis" in frontend_html or "hypothesis-banner" in frontend_html
    assert "Targeted Identities" in frontend_html or "Originating IPs" in frontend_html

    # 2. Incident severity and confidence
    assert "confidence-gauge" in frontend_html or "Epistemic Confidence Score" in frontend_html
    assert "sev-CRITICAL" in frontend_html
    assert "sev-HIGH" in frontend_html
    assert "sev-MEDIUM" in frontend_html
    assert "sev-LOW" in frontend_html
    assert "SEVERITY" in frontend_html

    # 3. Chronological attack timeline
    assert "soc-timeline" in frontend_html or "soc-timeline-track" in frontend_html
    assert "renderTimeline" in frontend_html
    assert "tl-filter-source" in frontend_html or "Filter Source" in frontend_html

    # 4. Correlated events
    assert "correlated-events-tbody" in frontend_html or "Constituent Correlated Telemetry" in frontend_html
    assert "renderCorrelatedEventsTable" in frontend_html
    assert "Graph Correlation Engine Attribution" in frontend_html or "correlations-reasons-list" in frontend_html

    # 5. AI-generated attack story
    assert "ai-story-content" in frontend_html or "AI Attack Story" in frontend_html
    assert "triggerAiGeneration" in frontend_html or "Generate AI Story" in frontend_html
    assert "Executive Summary" in frontend_html
    assert "Reconstructed Attack Stages" in frontend_html or "attack_stages" in frontend_html

    # 6. Evidence viewer
    assert "evidence-cards-container" in frontend_html or "Forensic Telemetry Evidence Inspector" in frontend_html
    assert "renderEvidenceCards" in frontend_html
    assert "toggleEvidence" in frontend_html or "expandAllEvidence" in frontend_html
    assert "Raw Telemetry Payload" in frontend_html or "raw-json-box" in frontend_html

    # 7. Investigation recommendations
    assert "playbook-container" in frontend_html or "Recommendations & Playbook" in frontend_html
    assert "playbook-progress" in frontend_html
    assert "Immediate Containment Actions" in frontend_html or "togglePlaybookTask" in frontend_html

    # 8. Incident status management
    assert "inv-status-actions" in frontend_html or "inv-status-mgmt-container" in frontend_html
    assert "submitStatusUpdate" in frontend_html or "openStatusModal" in frontend_html
    assert "inv-audit-trail-list" in frontend_html or "Analyst Triage Decisions" in frontend_html


def test_frontend_preserves_unrelated_dashboard_pages(frontend_html):
    """Verify that unrelated dashboard pages/tables remain intact."""
    # Overview KPI Metrics
    assert 'id="k-events"' in frontend_html
    assert 'id="k-windows"' in frontend_html
    assert 'id="k-anom"' in frontend_html
    assert 'id="k-incidents"' in frontend_html
    assert 'id="k-risk"' in frontend_html

    # 5-Minute Window Telemetry Table
    assert 'id="windows"' in frontend_html
    assert "Risk by 5-minute window" in frontend_html

    # Recent Events Table
    assert 'id="events"' in frontend_html
    assert "Latest events" in frontend_html


def test_frontend_navigation_and_design_requirements(frontend_html):
    """Verify professional SOC styling, theme support, and responsive layouts."""
    # Navigation tabs
    assert 'id="nav-btn-overview"' in frontend_html
    assert 'id="nav-btn-investigation"' in frontend_html
    assert "switchMainView" in frontend_html

    # Dark / Light Theme Support
    assert '[data-theme="dark"]' in frontend_html
    assert "toggleTheme" in frontend_html

    # Modal Dialog for Analyst Status Updates
    assert 'id="status-modal"' in frontend_html
    assert 'id="modal-note-input"' in frontend_html
    assert 'id="modal-analyst-id"' in frontend_html


def test_backend_investigation_endpoints(client):
    """Verify backend endpoints serving the Attack Investigation interface."""
    # List incidents
    res = client.get("/dashboard-api/incidents")
    assert res.status_code == 200
    incidents = res.json()
    assert len(incidents) >= 1
    inc_id = incidents[0]["incident_id"]

    # Full details endpoint (designed for investigation interface)
    details_res = client.get(f"/dashboard-api/incidents/{inc_id}/details")
    assert details_res.status_code == 200
    details = details_res.json()
    assert "incident" in details
    assert "story" in details
    assert "timeline" in details
    assert "related_events" in details
    assert "audit_trail" in details

    # Status update
    update_res = client.patch(
        f"/dashboard-api/incidents/{inc_id}/status",
        json={"status": "INVESTIGATING", "note": "Forensic investigation underway in Phase 8 interface."}
    )
    assert update_res.status_code == 200
    assert update_res.json()["status"] == "INVESTIGATING"

    # Audit trail verification
    audit_res = client.get(f"/dashboard-api/incidents/{inc_id}/audit-trail")
    assert audit_res.status_code == 200
    trail = audit_res.json()
    assert len(trail) >= 1
    assert any("Phase 8 interface" in entry.get("note", "") for entry in trail)
