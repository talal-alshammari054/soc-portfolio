CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('soc', 'grc')),
    is_demo       INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- Phase 2: SOC analysis. Raw uploads are never stored, only what detections found.
CREATE TABLE IF NOT EXISTS uploads (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    filename       TEXT    NOT NULL,
    fmt            TEXT    NOT NULL,
    uploaded_by    INTEGER NOT NULL REFERENCES users(id),
    uploaded_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    events_parsed  INTEGER NOT NULL,
    lines_skipped  INTEGER NOT NULL DEFAULT 0,
    alert_count    INTEGER NOT NULL DEFAULT 0,
    period_start   TEXT,
    period_end     TEXT
);

-- incidents.id is the shared reference ID used by both SOC and GRC.
CREATE TABLE IF NOT EXISTS incidents (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    upload_id       INTEGER NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    kind            TEXT    NOT NULL,
    severity        TEXT    NOT NULL CHECK (severity IN ('MEDIUM', 'HIGH', 'CRITICAL')),
    priority        INTEGER NOT NULL,
    priority_level  TEXT    NOT NULL CHECK (priority_level IN ('medium', 'high', 'critical')),
    source_ip       TEXT    NOT NULL DEFAULT '',
    location        TEXT    NOT NULL DEFAULT '',
    users           TEXT    NOT NULL DEFAULT '[]',
    ips             TEXT    NOT NULL DEFAULT '[]',
    hosts           TEXT    NOT NULL DEFAULT '[]',
    first_seen      TEXT    NOT NULL,
    last_seen       TEXT    NOT NULL,
    alert_count     INTEGER NOT NULL,
    event_count     INTEGER NOT NULL,
    status          TEXT    NOT NULL DEFAULT 'open',
    created_at      TEXT    NOT NULL DEFAULT (datetime('now')),
    -- Phase 4: stored rule-based translations (see app/translation.py)
    technical_description TEXT NOT NULL DEFAULT '',
    soc_steps             TEXT NOT NULL DEFAULT '',
    control_ids           TEXT NOT NULL DEFAULT '[]',
    translation_engine    TEXT NOT NULL DEFAULT '',
    translated_at         TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id      INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    kind             TEXT    NOT NULL,
    severity         TEXT    NOT NULL,
    title            TEXT    NOT NULL,
    priority         INTEGER NOT NULL,
    priority_level   TEXT    NOT NULL,
    priority_factors TEXT    NOT NULL DEFAULT '[]',
    source_ip        TEXT    NOT NULL DEFAULT '',
    users            TEXT    NOT NULL DEFAULT '[]',
    count            INTEGER NOT NULL,
    first_seen       TEXT    NOT NULL,
    last_seen        TEXT    NOT NULL,
    mitre            TEXT    NOT NULL DEFAULT '[]',
    details          TEXT    NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS incident_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id     INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    seq             INTEGER NOT NULL,
    time            TEXT    NOT NULL,
    event_id        INTEGER NOT NULL,
    event_name      TEXT    NOT NULL,
    user            TEXT    NOT NULL DEFAULT '',
    source_ip       TEXT    NOT NULL DEFAULT '',
    host            TEXT    NOT NULL DEFAULT '',
    logon_type      TEXT    NOT NULL DEFAULT '',
    logon_type_name TEXT    NOT NULL DEFAULT '',
    failure_reason  TEXT    NOT NULL DEFAULT '',
    status          TEXT    NOT NULL DEFAULT 'normal',
    location        TEXT    NOT NULL DEFAULT '',
    alert_kinds     TEXT    NOT NULL DEFAULT '[]'
);

-- GRC requests shown to SOC as technical tasks (created in Phases 3-4).
CREATE TABLE IF NOT EXISTS tasks (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id     INTEGER REFERENCES incidents(id) ON DELETE SET NULL,
    request_text    TEXT    NOT NULL,
    technical_text  TEXT    NOT NULL,
    status          TEXT    NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'done')),
    created_by      INTEGER REFERENCES users(id),
    created_at      TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_by      INTEGER REFERENCES users(id),
    updated_at      TEXT,
    request_type    TEXT    NOT NULL DEFAULT 'other',
    translation_source TEXT NOT NULL DEFAULT 'rules'
);

CREATE INDEX IF NOT EXISTS idx_incidents_priority ON incidents(priority DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id);
CREATE INDEX IF NOT EXISTS idx_events_incident ON incident_events(incident_id, seq);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status, id);

-- Phase 3: GRC interface.
CREATE TABLE IF NOT EXISTS risks (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id     INTEGER REFERENCES incidents(id) ON DELETE SET NULL,
    title           TEXT    NOT NULL,
    control_id      TEXT    NOT NULL,
    severity        TEXT    NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    recommendation  TEXT    NOT NULL,
    status          TEXT    NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open', 'in_treatment', 'accepted', 'closed')),
    created_by      INTEGER REFERENCES users(id),
    created_at      TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_by      INTEGER REFERENCES users(id),
    updated_at      TEXT
);

CREATE TABLE IF NOT EXISTS incident_notes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id     INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    author_id       INTEGER REFERENCES users(id),
    body            TEXT    NOT NULL,
    created_at      TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_risks_status ON risks(status, id);
CREATE INDEX IF NOT EXISTS idx_notes_incident ON incident_notes(incident_id, id);

-- Phase 4: plain-language GRC view of each incident, one row per UI language.
CREATE TABLE IF NOT EXISTS incident_business (
    incident_id     INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    lang            TEXT    NOT NULL CHECK (lang IN ('ar', 'en')),
    summary         TEXT    NOT NULL,
    why             TEXT    NOT NULL,
    action          TEXT    NOT NULL,
    severity_label  TEXT    NOT NULL,
    related         TEXT    NOT NULL DEFAULT '[]',
    controls        TEXT    NOT NULL DEFAULT '[]',
    PRIMARY KEY (incident_id, lang)
);
