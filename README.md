# SecureCloud AI - phase 2 (ML, services, dashboard, CI/CD)

Companion code for the "Lab guide part 2" PDF.

| Folder | Content |
|---|---|
| ml/ | Dataset generator and offline training with a quality gate |
| ml-service/ | Private inference API (loads the model from versioned S3 at startup) |
| dashboard-backend/ | Reads collector events from S3, builds windows, asks the ML service, correlates attack chains, and serves AI stories |
| dashboard-frontend/ | Static dashboard served by nginx under /dashboard/ with interactive incident storytelling |
| terraform/ | Overlay for the phase 1 project: HTTPS with ACM + ECS Fargate services + internal ALB |
| tools/ | Packaging, image build/push (run on the EC2 host), test event generator |
| iam/ | Least-privilege IAM roles as code (disabled in the lab) |
| tests/ | Automated tests (pytest) |
| .gitlab-ci.yml | DevSecOps pipeline |

---

## Phase 5: AI-Powered Attack Story Generation (Groq API)

Phase 5 introduces an AI storytelling and attack reconstruction layer powered by the official **Groq Python SDK** and LLaMA models (`llama-3.3-70b-versatile`). It evaluates correlated multi-stage incidents from CloudTrail and GuardDuty and synthesizes human-readable, executive-ready attack stories with zero hallucinations.

### 1. Obtaining a Groq API Key
1. Create or log in to your account at [Groq Console](https://console.groq.com/).
2. Navigate to [Groq API Keys](https://console.groq.com/keys).
3. Click **Create API Key**, copy the secret key (prefixed with `gsk_`), and store it securely.

### 2. Environment Variables Configuration
Configure the following environment variables in your deployment environment or `.env` file:

```bash
# Required for AI storytelling (gracefully falls back to deterministic analysis if unset)
export GROQ_API_KEY="gsk_..."

# Optional model selection (default: llama-3.3-70b-versatile)
export GROQ_MODEL="llama-3.3-70b-versatile"

# Optional client timeout in seconds (default: 30)
export GROQ_TIMEOUT_SECONDS="30"
```

> [!WARNING]
> Never commit `GROQ_API_KEY` to source control or expose it to frontend clients.

### 3. Installation
Install project dependencies including `groq>=0.11.0`:

```bash
pip install -r dashboard-backend/requirements.txt
```

### 4. Running the Dashboard Backend
Start the dashboard backend service with Uvicorn:

```bash
cd dashboard-backend
uvicorn app:app --host 0.0.0.0 --port 8000 --reload
```

### 5. Generating an Incident Attack Story
#### Via REST API:
Generate or retrieve an AI Attack Story for an incident:

```bash
curl -X POST http://localhost:8000/dashboard-api/incidents/<INCIDENT_ID>/ai-story
```

Alternative standard route:
```bash
curl -X POST http://localhost:8000/api/incidents/<INCIDENT_ID>/generate-story
```

#### Via Frontend:
1. Open the dashboard at `http://localhost:8000/dashboard-frontend/index.html`.
2. Expand any correlated security incident in the **Correlated Security Incidents & Attack Storyboard** section.
3. Click the **"🤖 Generate AI Story (Groq)"** button.
4. The dashboard will query Groq and render the executive summary, reconstructed kill-chain stages, MITRE ATT&CK corroboration, event-by-event timeline explanations, SOC checklist, and telemetry limitations.

### 6. Security and Privacy Considerations
- **Epistemic Integrity & Zero-Hallucination**: The story generator filters all referenced event IDs against the incident's verifiable evidence set. Hallucinated event IDs or phantom telemetry are stripped.
- **Prompt Injection Defense**: All telemetry fields from CloudTrail/GuardDuty are wrapped in `<untrusted_event_data>` blocks and sanitized against prompt override payloads.
- **Sensitive Data Redaction**: Credential parameters (access keys, passwords, session tokens, authorization headers) are automatically redacted before sending payloads to Groq.
- **Graceful Fallback**: If Groq is rate-limited, unreachable, or unconfigured, the backend automatically falls back to deterministic rule-based analysis without interrupting service.
- **No Autonomous Remediation**: The AI serves strictly in an advisory capacity for SOC analysts. It does not execute automated AWS mitigation commands.

---

## Phase 6: Database Integration & Persistent Security Triage

Phase 6 integrates persistent storage across both **PostgreSQL (AWS RDS in production)** and **SQLite (local development/testing)** using SQLAlchemy and safe migration scripts.

### 1. Database Schema (`sec_*` isolation)
All tables use the `sec_` prefix to guarantee **zero collision** with existing application tables (such as Taiga):

* **`sec_incidents`**: Stores incident IDs, titles, severity, status (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`), confidence scores, entity anchors (identities, source IPs, affected resources), correlation reasons, and attack hypotheses.
* **`sec_incident_events`**: Stores normalized CloudTrail, GuardDuty, and ML anomaly evidence linked to their parent incidents.
* **`sec_timeline_entries`**: Stores reconstructed chronological steps, descriptions, MITRE tactics/techniques, and evidence references.
* **`sec_ai_narratives`**: Stores AI-generated attack stories from Groq (executive summaries, attack hypotheses, stages, MITRE analyses, playbook steps, limitations, metadata).
* **`sec_analyst_decisions`**: Stores an immutable audit trail of analyst triage decisions (state transitions, notes, analyst identifiers, timestamps).

### 2. Migration Script
The schema migration is defined in:
* [`dashboard-backend/migrations/001_create_security_incident_tables.sql`](file:///home/messi/Downloads/securecloud-phase2/dashboard-backend/migrations/001_create_security_incident_tables.sql)
It uses `CREATE TABLE IF NOT EXISTS` and ANSI-standard SQL, ensuring that existing tables and data are never dropped or modified.

### 3. Database Configuration
Configure `DATABASE_URL` in `.env` or your deployment environment:

```bash
# Production PostgreSQL (RDS)
export DATABASE_URL="postgresql://taigaadmin:<password>@<rds_endpoint>:5432/taiga"

# Local Development / Testing (Default)
export DATABASE_URL="sqlite:///securecloud.db"
```

---

## Phase 7: RESTful Security Operations APIs (`/api/incidents`)

Production-ready REST APIs secured with Role-Based Access Control (RBAC), input validation, pagination, and audit logging.

### 1. Authentication & Authorization
Supply credentials via either header:
* `X-API-Key: <key>`
* `Authorization: Bearer <key>`

Preconfigured API keys (configurable via `SECURECLOUD_API_KEYS`):
| Key | Role | Permissions |
|---|---|---|
| `sec-viewer-key-2026` | `viewer` | Read-only access to incidents, timelines, and stories |
| `sec-analyst-key-2026` | `analyst` | Read access + incident status triage + on-demand analysis |
| `sec-admin-key-2026` | `admin` | Full administrative access |

### 2. Available Endpoints

#### `GET /api/incidents`
* **Access**: `viewer`, `analyst`, `admin`
* **Query Parameters**:
  * `limit` (default: 20, 1–100)
  * `offset` (default: 0)
  * `status` (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`)
  * `severity` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
  * `identity` (filter by IAM username/principal)
* **Response**: Paginated envelope `{"items": [...], "total": int, "limit": int, "offset": int, "has_more": bool}`

#### `GET /api/incidents/{incident_id}`
* **Access**: `viewer`, `analyst`, `admin`
* **Response**: Full incident telemetry details, affected identities, IPs, and resources.

#### `GET /api/incidents/{incident_id}/timeline`
* **Access**: `viewer`, `analyst`, `admin`
* **Query Parameters**: `limit` (default: 50), `offset` (default: 0)
* **Response**: Chronological reconstructed attack timeline with MITRE ATT&CK tactics/techniques.

#### `GET /api/incidents/{incident_id}/story`
* **Access**: `viewer`, `analyst`, `admin`
* **Query Parameters**: `include_ai` (default: true)
* **Response**: Comprehensive 7-question investigation narrative and corroborated AI story.

#### `POST /api/incidents/{incident_id}/status`
* **Access**: `analyst`, `admin` (Returns `403 Forbidden` for `viewer`)
* **Request Body**:
  ```json
  {
    "status": "INVESTIGATING",
    "note": "Beginning forensic triage on CloudTrail logs."
  }
  ```
* **Response**: Updated incident object; logs decision to immutable database audit trail.

#### `POST /api/incidents/analyze`
* **Access**: `analyst`, `admin` (Returns `403 Forbidden` for `viewer`)
* **Request Body**:
  ```json
  {
    "incident_id": "INC-20D05A83",
    "force_refresh": false
  }
  ```
* **Response**: Synthesizes AI story for specified incident, or performs full correlation analysis across recent events.

---

## Phase 8: Frontend Integration & SOC Attack Investigation Interface

Phase 8 introduces a dedicated **Attack Investigation Interface** within the SecureCloud AI SOC console (`dashboard-frontend/index.html`), seamlessly transitioning analysts from high-level telemetry monitoring to deep-dive forensic attack reconstruction without redesigning unrelated dashboard pages.

### Key Components

1. **Incident Overview**:
   - Header with unique incident ID, title, affected IAM identities, originating source IPs, targeted AWS resources, and timeframe boundaries.
   - Attack Hypothesis callout distinguishing observed telemetry facts from analytical inferences.

2. **Incident Severity & Epistemic Confidence**:
   - Clear visual severity indicators (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`) with distinct color-coding.
   - Dynamic Confidence Score gauge (e.g., 95%) and Verification Level badges (`CONFIRMED_INCIDENT`, `STRONGLY_CORROBORATED_ANOMALY`, `UNCONFIRMED_HYPOTHESIS`).

3. **Interactive Chronological Attack Timeline**:
   - Step-by-step visual progression with connected nodes, sequence numbers, UTC timestamps, and elapsed time deltas (`+0m 00s`, `+2m 14s`).
   - MITRE ATT&CK tactic and technique pills.
   - Event descriptions and explicit correlation rationale callouts (`↳ Why correlated: Unified IAM identity...`).
   - Interactive filtering by telemetry source (`CloudTrail`, `GuardDuty`, `MLService`), severity level, and keyword search.
   - One-click "Inspect Evidence" links that automatically jump to and expand the corresponding event in the Evidence Viewer.

4. **Correlated Events Analysis**:
   - Explanation of the graph correlation engine logic (shared principals, common IPs, temporal proximity).
   - Searchable tabular view of all constituent security events with roles and direct inspect triggers.

5. **AI-Generated Attack Story (Groq LLaMA 3.3 70B)**:
   - Executive summary tailored for SOC leadership and CISOs.
   - Adversary intent, objectives, and potential infrastructure impact assessment.
   - Reconstructed kill-chain attack stages with evidence event cross-references.
   - MITRE ATT&CK matrix corroboration and epistemic limitations boundaries.
   - One-click generation and regeneration with live feedback and graceful fallback to rule-based 7-question stories.

6. **Forensic Evidence Viewer**:
   - Expandable event details with formatted attribute grids (IAM principal, source IP, target resource, user agent, error codes).
   - Formatted, syntax-styled raw JSON payload inspection with one-click copy to clipboard.

7. **Investigation Recommendations & SOC Playbook**:
   - Actionable interactive checklist categorized into Immediate Containment, Identity & Access Audit, and Workload Protection.
   - Checklist state persisted across browser sessions in `localStorage`.
   - Plausible benign alternative explanations to prevent false convictions.
   - Copyable AWS CLI containment commands pre-populated with incident entities.

8. **Incident Status Management & Audit Trail**:
   - Workflow state transitions (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`).
   - Interactive modal dialog capturing analyst identifier and triage justification notes.
   - Immutable database audit trail displaying timestamped transition history, previous status, new status, and analyst remarks.

---

## Local Testing

Train model and run full test suite (including all 7 attack story scenarios and unit tests):
```bash
cd ml && pip install -r requirements.txt && python generate_dataset.py && python train.py
cd ..
MODEL_PATH=ml/model.joblib pytest tests -v
```
