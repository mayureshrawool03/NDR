// PostgreSQL schema of the CSIRT-Fin threat-intelligence module (tables prefixed ti_). It lives in the same PostgreSQL the platform already uses for alerts, the inventory and the
// reputation cache: this is low-volume curated state, not raw telemetry, and it needs no ClickHouse DDL. Telemetry stays in ClickHouse and is only ever READ.
// Applied idempotently by initNotify() (the same call the migrate Job and the notifier already make).
export const TI_SCHEMA = `
-- ---------------------------------------------------------------- sources and indicators
CREATE TABLE IF NOT EXISTS ti_sources (
  id TEXT PRIMARY KEY, title TEXT NOT NULL, reference TEXT NOT NULL DEFAULT '', issued TEXT, tlp TEXT, severity TEXT, classification TEXT,
  kind TEXT NOT NULL DEFAULT 'advisory', created_at BIGINT NOT NULL, created_by TEXT
);
CREATE TABLE IF NOT EXISTS ti_iocs (
  id BIGSERIAL PRIMARY KEY, type TEXT NOT NULL, normalized TEXT NOT NULL, original TEXT NOT NULL, matchable BOOLEAN NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','expired','revoked')),
  review_status TEXT NOT NULL DEFAULT 'pending' CHECK (review_status IN ('pending','confirmed','needs_attention','false_positive')),
  classification TEXT, source_confidence REAL,             -- confidence is NULL unless the source provided one
  expires_at BIGINT, expiry_basis TEXT NOT NULL DEFAULT 'platform default (the source gives none)',
  first_imported_at BIGINT NOT NULL, last_seen_in_source_at BIGINT NOT NULL, imported_by TEXT,
  reviewed_by TEXT, reviewed_at BIGINT, review_note TEXT, tags TEXT[] NOT NULL DEFAULT '{}',
  detections INTEGER NOT NULL DEFAULT 0, last_detection_at BIGINT,
  UNIQUE (type, normalized)
);
CREATE INDEX IF NOT EXISTS ti_iocs_state ON ti_iocs (status, review_status, expires_at);
CREATE INDEX IF NOT EXISTS ti_iocs_type ON ti_iocs (type, normalized);
CREATE TABLE IF NOT EXISTS ti_ioc_sources (
  ioc_id BIGINT NOT NULL REFERENCES ti_iocs(id) ON DELETE CASCADE, source_id TEXT NOT NULL REFERENCES ti_sources(id), original TEXT NOT NULL,
  expanded_from TEXT, section TEXT, note TEXT, file_name TEXT, imported_at BIGINT NOT NULL, import_id BIGINT,
  PRIMARY KEY (ioc_id, source_id, original)
);
CREATE INDEX IF NOT EXISTS ti_ioc_sources_src ON ti_ioc_sources (source_id);
CREATE TABLE IF NOT EXISTS ti_ioc_history (
  id BIGSERIAL PRIMARY KEY, ioc_id BIGINT NOT NULL REFERENCES ti_iocs(id) ON DELETE CASCADE, ts BIGINT NOT NULL, actor TEXT, event TEXT NOT NULL, from_value TEXT, to_value TEXT, detail JSONB
);
CREATE INDEX IF NOT EXISTS ti_ioc_history_ioc ON ti_ioc_history (ioc_id, id DESC);
CREATE TABLE IF NOT EXISTS ti_imports (
  id BIGSERIAL PRIMARY KEY, ts BIGINT NOT NULL, actor TEXT NOT NULL, label TEXT, counts JSONB NOT NULL, report JSONB NOT NULL
);

-- ---------------------------------------------------------------- detections (IOC matches, C2, behavioural, correlation)
CREATE TABLE IF NOT EXISTS ti_detections (
  id BIGSERIAL PRIMARY KEY, dedupe_key TEXT NOT NULL UNIQUE, rule TEXT NOT NULL, category TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('informational','low','medium','high','critical')), confidence TEXT NOT NULL,
  host_ip TEXT, host_name TEXT, host_env TEXT, host_criticality TEXT, peer_ip TEXT, dst_port INTEGER, protocol TEXT, direction TEXT, action TEXT,
  ioc_id BIGINT, indicator TEXT, advisories TEXT[] NOT NULL DEFAULT '{}',
  first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL, events BIGINT NOT NULL DEFAULT 0, bytes BIGINT, window_sec INTEGER,
  evidence JSONB NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','reviewing','resolved','false_positive')), status_by TEXT, status_at BIGINT, note TEXT,
  notified_at BIGINT, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS ti_det_host ON ti_detections (host_ip, last_seen DESC);
CREATE INDEX IF NOT EXISTS ti_det_peer ON ti_detections (peer_ip, last_seen DESC);
CREATE INDEX IF NOT EXISTS ti_det_cat ON ti_detections (category, last_seen DESC);
CREATE INDEX IF NOT EXISTS ti_det_ioc ON ti_detections (ioc_id);
CREATE INDEX IF NOT EXISTS ti_det_status ON ti_detections (status, severity, last_seen DESC);
CREATE TABLE IF NOT EXISTS ti_state (key TEXT PRIMARY KEY, value JSONB NOT NULL, updated_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS ti_rule_settings (rule TEXT PRIMARY KEY, enabled BOOLEAN NOT NULL DEFAULT TRUE, params JSONB NOT NULL DEFAULT '{}'::jsonb, updated_by TEXT, updated_at BIGINT NOT NULL);

-- ---------------------------------------------------------------- historical hunts
CREATE TABLE IF NOT EXISTS ti_hunts (
  id BIGSERIAL PRIMARY KEY, ts BIGINT NOT NULL, actor TEXT NOT NULL, kinds TEXT[] NOT NULL, requested_days INTEGER NOT NULL, requested_from BIGINT NOT NULL, requested_to BIGINT NOT NULL,
  searched_from BIGINT, searched_to BIGINT, status TEXT NOT NULL, events BIGINT NOT NULL DEFAULT 0, hosts INTEGER NOT NULL DEFAULT 0, first_seen BIGINT, last_seen BIGINT,
  params JSONB NOT NULL, result JSONB, duration_ms INTEGER, error TEXT
);
CREATE INDEX IF NOT EXISTS ti_hunts_ts ON ti_hunts (ts DESC);

-- ---------------------------------------------------------------- host investigation state
CREATE TABLE IF NOT EXISTS ti_host_state (
  host_ip TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','investigating','contained','closed')),
  verdict TEXT NOT NULL DEFAULT 'none' CHECK (verdict IN ('none','confirmed_compromise','false_positive','benign_activity')),
  verdict_by TEXT, verdict_at BIGINT, verdict_basis TEXT, assignee TEXT, updated_at BIGINT NOT NULL, updated_by TEXT
);
CREATE TABLE IF NOT EXISTS ti_host_notes (id BIGSERIAL PRIMARY KEY, host_ip TEXT NOT NULL, ts BIGINT NOT NULL, author TEXT NOT NULL, body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 4000));
CREATE INDEX IF NOT EXISTS ti_host_notes_ip ON ti_host_notes (host_ip, id DESC);

-- ---------------------------------------------------------------- block safety inputs
-- kind 'never_block': an address or network that must never be blocked (an administrator's allow-list). kind 'protected_service': a service whose traffic a block must not disturb.
CREATE TABLE IF NOT EXISTS ti_protected (
  id BIGSERIAL PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('never_block','protected_service')), name TEXT NOT NULL, cidr TEXT NOT NULL, ports INTEGER[] NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL, created_at BIGINT NOT NULL, expires_at BIGINT, deleted BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE TABLE IF NOT EXISTS ti_provider_ranges (provider TEXT NOT NULL, cidr TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('cloud','cdn','proxy','shared_hosting')), source TEXT NOT NULL, loaded_at BIGINT NOT NULL, PRIMARY KEY (provider, cidr));

-- ---------------------------------------------------------------- enforcement workflow (alert-only until an administrator enables it)
CREATE TABLE IF NOT EXISTS ti_block_requests (
  id TEXT PRIMARY KEY, target TEXT NOT NULL, target_kind TEXT NOT NULL CHECK (target_kind IN ('ip','cidr')),
  direction TEXT NOT NULL CHECK (direction IN ('inbound','outbound','both')), scope JSONB NOT NULL DEFAULT '{}'::jsonb, reason TEXT NOT NULL, evidence_refs JSONB NOT NULL DEFAULT '{}'::jsonb,
  status TEXT NOT NULL CHECK (status IN ('draft','pending_approval','approved','rejected','applied','verified','unhealthy','rolled_back','expired','cancelled','failed')),
  requested_by TEXT NOT NULL, requested_at BIGINT NOT NULL, assessment JSONB NOT NULL, assessment_at BIGINT NOT NULL, verdict TEXT NOT NULL,
  approved_by TEXT, approved_at BIGINT, approval_note TEXT, rejected_by TEXT, rejected_at BIGINT, reject_note TEXT,
  expires_at BIGINT NOT NULL, mode TEXT NOT NULL, firewall_change_ref TEXT, applied_by TEXT, applied_at BIGINT,
  pre_health JSONB, post_health JSONB, health_verdict TEXT, rollback JSONB, incident_id TEXT, updated_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS ti_block_status ON ti_block_requests (status, requested_at DESC);
CREATE TABLE IF NOT EXISTS ti_enforcement_audit (
  id BIGSERIAL PRIMARY KEY, ts BIGINT NOT NULL, actor TEXT NOT NULL, request_id TEXT, action TEXT NOT NULL, from_status TEXT, to_status TEXT, detail JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS ti_enf_audit_req ON ti_enforcement_audit (request_id, id);
CREATE INDEX IF NOT EXISTS ti_enf_audit_ts ON ti_enforcement_audit (ts DESC);
-- the audit trail is append-only: not even the application role can rewrite history
CREATE OR REPLACE FUNCTION ti_audit_immutable() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'ti_enforcement_audit is append-only'; END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS ti_audit_no_update ON ti_enforcement_audit;
CREATE TRIGGER ti_audit_no_update BEFORE UPDATE OR DELETE ON ti_enforcement_audit FOR EACH ROW EXECUTE FUNCTION ti_audit_immutable();

CREATE TABLE IF NOT EXISTS ti_health_targets (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('http','tcp')), url TEXT, host TEXT, port INTEGER, method TEXT NOT NULL DEFAULT 'GET',
  expected_codes INTEGER[] NOT NULL DEFAULT '{200}', max_latency_ms INTEGER NOT NULL DEFAULT 3000, critical BOOLEAN NOT NULL DEFAULT TRUE, enabled BOOLEAN NOT NULL DEFAULT TRUE,
  updated_by TEXT, updated_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS ti_health_checks (
  id BIGSERIAL PRIMARY KEY, ts BIGINT NOT NULL, request_id TEXT, phase TEXT NOT NULL CHECK (phase IN ('pre','post','manual')), target_id TEXT NOT NULL, target_name TEXT NOT NULL,
  ok BOOLEAN NOT NULL, status_code INTEGER, latency_ms INTEGER, error TEXT, detail JSONB
);
CREATE INDEX IF NOT EXISTS ti_health_req ON ti_health_checks (request_id, ts);
CREATE INDEX IF NOT EXISTS ti_health_ts ON ti_health_checks (ts DESC);
CREATE TABLE IF NOT EXISTS ti_incidents (
  id TEXT PRIMARY KEY, ts BIGINT NOT NULL, severity TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, host_ip TEXT, request_id TEXT,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','investigating','resolved')), summary JSONB NOT NULL, updated_at BIGINT NOT NULL, updated_by TEXT
);
CREATE TABLE IF NOT EXISTS ti_evidence_snapshots (id BIGSERIAL PRIMARY KEY, ts BIGINT NOT NULL, request_id TEXT, incident_id TEXT, kind TEXT NOT NULL, row_count INTEGER NOT NULL, data JSONB NOT NULL);
-- AI explanations: the API stores the evidence package and asks; the AI worker (the only process allowed to reach Ollama) answers. Advisory text only; it executes nothing.
CREATE TABLE IF NOT EXISTS ti_ai_notes (
  kind TEXT NOT NULL, ref TEXT NOT NULL, ts BIGINT NOT NULL, model TEXT, status TEXT NOT NULL CHECK (status IN ('pending','running','completed','failed')), result JSONB NOT NULL DEFAULT '{}'::jsonb,
  evidence JSONB, requested_by TEXT, requested_at BIGINT, attempts INTEGER NOT NULL DEFAULT 0, locked_until BIGINT NOT NULL DEFAULT 0, error TEXT, PRIMARY KEY (kind, ref)
);
ALTER TABLE ti_ai_notes ADD COLUMN IF NOT EXISTS evidence JSONB;
ALTER TABLE ti_ai_notes ADD COLUMN IF NOT EXISTS requested_by TEXT;
ALTER TABLE ti_ai_notes ADD COLUMN IF NOT EXISTS requested_at BIGINT;
ALTER TABLE ti_ai_notes ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ti_ai_notes ADD COLUMN IF NOT EXISTS locked_until BIGINT NOT NULL DEFAULT 0;
ALTER TABLE ti_ai_notes ADD COLUMN IF NOT EXISTS error TEXT;
`
