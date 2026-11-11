-- Phase 6: Database Integration Schema Migration
-- SecureCloud AI: Incident Reconstruction, Timeline & AI Narrative Storage
-- Compatible with PostgreSQL 15+ and SQLite 3.30+
-- Safety: NEVER modifies or drops existing database tables. Uses IF NOT EXISTS.

-- 1. Security Incidents Table
CREATE TABLE IF NOT EXISTS sec_incidents (
    incident_id VARCHAR(64) PRIMARY KEY,
    title VARCHAR(255) NOT NULL,
    severity VARCHAR(32) NOT NULL DEFAULT 'MEDIUM',
    status VARCHAR(32) NOT NULL DEFAULT 'OPEN',
    confidence REAL NOT NULL DEFAULT 0.8,
    first_seen VARCHAR(64) NOT NULL,
    last_seen VARCHAR(64) NOT NULL,
    primary_identity VARCHAR(128),
    affected_identities TEXT NOT NULL DEFAULT '[]',
    source_ips TEXT NOT NULL DEFAULT '[]',
    affected_resources TEXT NOT NULL DEFAULT '[]',
    correlation_reasons TEXT NOT NULL DEFAULT '[]',
    mitre_tactics TEXT NOT NULL DEFAULT '[]',
    attack_hypothesis TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_sec_incidents_status ON sec_incidents(status);
CREATE INDEX IF NOT EXISTS idx_sec_incidents_severity ON sec_incidents(severity);
CREATE INDEX IF NOT EXISTS idx_sec_incidents_first_seen ON sec_incidents(first_seen);

-- 2. Incident-Event Relationships Table
CREATE TABLE IF NOT EXISTS sec_incident_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id VARCHAR(64) NOT NULL,
    event_id VARCHAR(128) NOT NULL,
    source VARCHAR(64) NOT NULL,
    event_name VARCHAR(128),
    timestamp VARCHAR(64) NOT NULL,
    severity VARCHAR(32),
    user_identity VARCHAR(128),
    source_ip VARCHAR(64),
    resource VARCHAR(255),
    correlation_role VARCHAR(128),
    raw_event TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES sec_incidents(incident_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sec_events_inc_id ON sec_incident_events(incident_id);
CREATE INDEX IF NOT EXISTS idx_sec_events_event_id ON sec_incident_events(event_id);

-- 3. Timeline Entries Table
CREATE TABLE IF NOT EXISTS sec_timeline_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id VARCHAR(64) NOT NULL,
    step_number INTEGER NOT NULL,
    timestamp VARCHAR(64) NOT NULL,
    event_id VARCHAR(128) NOT NULL,
    event_source VARCHAR(64) NOT NULL,
    event_description TEXT NOT NULL,
    severity VARCHAR(32) NOT NULL,
    mitre_tactic VARCHAR(64),
    mitre_technique VARCHAR(64),
    correlation_explanation TEXT NOT NULL,
    original_event_reference TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES sec_incidents(incident_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sec_tl_inc_id ON sec_timeline_entries(incident_id);

-- 4. AI-Generated Narratives Table
CREATE TABLE IF NOT EXISTS sec_ai_narratives (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id VARCHAR(64) NOT NULL,
    title VARCHAR(255) NOT NULL,
    executive_summary TEXT NOT NULL,
    attack_hypothesis TEXT NOT NULL,
    confidence VARCHAR(32) NOT NULL,
    potential_impact TEXT,
    timeline_explanation TEXT,
    attack_stages TEXT,
    mitre_analysis TEXT,
    recommended_investigation_steps TEXT,
    limitations TEXT,
    model VARCHAR(128),
    provider VARCHAR(64),
    generated_at VARCHAR(64),
    is_ai_generated BOOLEAN DEFAULT 1,
    raw_narrative TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES sec_incidents(incident_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sec_ai_inc_id ON sec_ai_narratives(incident_id);

-- 5. Analyst Decisions & Audit Log Table
CREATE TABLE IF NOT EXISTS sec_analyst_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id VARCHAR(64) NOT NULL,
    previous_status VARCHAR(32),
    new_status VARCHAR(32) NOT NULL,
    note TEXT,
    analyst_id VARCHAR(128) DEFAULT 'security-analyst',
    timestamp VARCHAR(64) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES sec_incidents(incident_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sec_decisions_inc_id ON sec_analyst_decisions(incident_id);
