CREATE TABLE meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    revision INTEGER NOT NULL DEFAULT 0 CHECK (revision >= 0),
    epoch INTEGER NOT NULL DEFAULT 0 CHECK (epoch >= 0),
    cleared_at INTEGER,
    partial_since INTEGER,
    app_running INTEGER NOT NULL DEFAULT 0 CHECK (app_running IN (0,1))
);
INSERT INTO meta(id) VALUES (1);
CREATE TABLE rules (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    rule_json TEXT NOT NULL,
    effective_from INTEGER NOT NULL
);
CREATE INDEX rules_account ON rules(account_id);
CREATE TABLE runs (
    id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    due_at INTEGER NOT NULL,
    local_date TEXT NOT NULL,
    minute TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued','checking','sending','verifying','confirmed','skipped','failed','unconfirmed')),
    reason TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count IN (0,1)),
    claim_at INTEGER,
    sent_at INTEGER,
    finished_at INTEGER,
    UNIQUE(account_id,local_date,minute)
);
CREATE INDEX runs_due ON runs(due_at);
CREATE TABLE requests (
    id TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL CHECK (epoch >= 0),
    started_at INTEGER NOT NULL,
    ended_at INTEGER NOT NULL,
    session_tag TEXT,
    model TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('success','error','cancelled')),
    final_slot TEXT,
    ttft_ms INTEGER CHECK (ttft_ms >= 0),
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
    attempt_count INTEGER NOT NULL CHECK (attempt_count >= 0)
);
CREATE INDEX requests_session ON requests(session_tag,model,started_at);
CREATE INDEX requests_ended ON requests(ended_at);
CREATE TABLE attempts (
    request_id TEXT NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 1),
    account_id TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    ended_at INTEGER NOT NULL,
    http_status INTEGER CHECK (http_status BETWEEN 100 AND 599),
    outcome TEXT NOT NULL CHECK (outcome IN ('success','network','http','aborted')),
    input TEXT,
    cached TEXT,
    output TEXT,
    complete INTEGER NOT NULL CHECK (complete IN (0,1)),
    PRIMARY KEY(request_id,ordinal)
);
CREATE INDEX attempts_account ON attempts(account_id,ended_at);
CREATE TABLE switches (
    id TEXT PRIMARY KEY,
    at INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('serving','session')),
    from_slot TEXT,
    to_slot TEXT,
    reason TEXT NOT NULL,
    model TEXT,
    before_id TEXT REFERENCES requests(id) ON DELETE SET NULL,
    after_id TEXT REFERENCES requests(id) ON DELETE SET NULL
);
CREATE INDEX switches_at ON switches(at);
CREATE TABLE quota_samples (
    account_id TEXT NOT NULL,
    observed_at INTEGER NOT NULL,
    five_hour TEXT NOT NULL,
    weekly TEXT NOT NULL,
    PRIMARY KEY(account_id,observed_at)
);
CREATE INDEX quota_observed ON quota_samples(observed_at);
