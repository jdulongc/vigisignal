-- Migration 003 : Schéma cœur VigiSignal v3 (audit_vigisignal.md)
-- Catalogue KEV/CERT-FR complet, observations append-only N:N, EPSS local,
-- modèle 2 dimensions / 3 files, triage, manifests reproductibles, santé & IA isolée.

CREATE TABLE IF NOT EXISTS kev_catalog (
    cve_id TEXT PRIMARY KEY,
    vendor_project TEXT,
    product TEXT,
    vulnerability_name TEXT,
    date_added TEXT,
    due_date TEXT,
    known_ransomware INTEGER NOT NULL DEFAULT 0,
    short_description TEXT,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_kev_date_added ON kev_catalog(date_added DESC);

CREATE TABLE IF NOT EXISTS certfr_catalog (
    cve_id TEXT NOT NULL,
    ref_id TEXT NOT NULL,
    feed_type TEXT NOT NULL,
    title TEXT,
    url TEXT,
    published_at TEXT,
    first_seen_at TEXT NOT NULL,
    PRIMARY KEY(cve_id, ref_id)
);
CREATE INDEX IF NOT EXISTS idx_certfr_cve ON certfr_catalog(cve_id);

CREATE TABLE IF NOT EXISTS observations (
    obs_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    external_id TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    version_num INTEGER NOT NULL DEFAULT 1,
    scope TEXT NOT NULL DEFAULT 'single_cve',
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    published_at TEXT,
    observed_at TEXT NOT NULL,
    vendor_hint TEXT,
    product_hint TEXT,
    cvss_score REAL,
    cvss_vector TEXT,
    cwes_json TEXT NOT NULL DEFAULT '[]',
    cpes_json TEXT NOT NULL DEFAULT '[]',
    purls_json TEXT NOT NULL DEFAULT '[]',
    tags_json TEXT NOT NULL DEFAULT '[]',
    structured_flags_json TEXT NOT NULL DEFAULT '{}',
    diff_summary TEXT
);
CREATE INDEX IF NOT EXISTS idx_obs_source_ext ON observations(source_id, external_id, version_num DESC);
CREATE INDEX IF NOT EXISTS idx_obs_hash ON observations(content_hash);
CREATE INDEX IF NOT EXISTS idx_obs_run_id ON observations(run_id);
CREATE INDEX IF NOT EXISTS idx_obs_observed ON observations(observed_at DESC);

CREATE TABLE IF NOT EXISTS observation_cves (
    obs_id INTEGER NOT NULL,
    cve_id TEXT NOT NULL,
    PRIMARY KEY(obs_id, cve_id),
    FOREIGN KEY(obs_id) REFERENCES observations(obs_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_obs_cves_cve ON observation_cves(cve_id);

CREATE TABLE IF NOT EXISTS epss_history (
    cve_id TEXT NOT NULL,
    score_date TEXT NOT NULL,
    epss REAL NOT NULL,
    percentile REAL NOT NULL DEFAULT 0.0,
    model_version TEXT,
    PRIMARY KEY(cve_id, score_date)
);
CREATE INDEX IF NOT EXISTS idx_epss_date ON epss_history(score_date);
CREATE INDEX IF NOT EXISTS idx_epss_cve_date ON epss_history(cve_id, score_date DESC);

CREATE TABLE IF NOT EXISTS signals_v3 (
    signal_key TEXT PRIMARY KEY,
    cve_id TEXT,
    title TEXT NOT NULL,
    title_plain TEXT,
    summary TEXT NOT NULL DEFAULT '',
    lane TEXT NOT NULL,
    priority_rank INTEGER NOT NULL DEFAULT 0,
    exploitation_level TEXT NOT NULL,
    exploitation_why TEXT NOT NULL DEFAULT '',
    exploitation_evidence_json TEXT NOT NULL DEFAULT '[]',
    impact_level TEXT NOT NULL,
    impact_why TEXT NOT NULL DEFAULT '',
    confidence_level TEXT NOT NULL,
    primary_sources_count INTEGER NOT NULL DEFAULT 0,
    contradictions_json TEXT NOT NULL DEFAULT '[]',
    kev_state TEXT NOT NULL DEFAULT 'unknown',
    kev_date TEXT,
    certfr_state TEXT NOT NULL DEFAULT 'unknown',
    certfr_url TEXT,
    nvd_state TEXT NOT NULL DEFAULT 'unknown',
    epss_value REAL,
    epss_percentile REAL,
    epss_delta_7d REAL,
    epss_delta_30d REAL,
    epss_as_of TEXT,
    epss_state TEXT NOT NULL DEFAULT 'not_fetched',
    epss_series_json TEXT NOT NULL DEFAULT '[]',
    cvss_score REAL,
    cvss_vector TEXT,
    patch_state TEXT NOT NULL DEFAULT 'unknown',
    patch_version TEXT,
    root_vendor TEXT,
    root_product TEXT,
    root_cpe TEXT,
    root_purl TEXT,
    attribution_source TEXT,
    downstream_vendors_json TEXT NOT NULL DEFAULT '[]',
    cwes_json TEXT NOT NULL DEFAULT '[]',
    sources_json TEXT NOT NULL DEFAULT '[]',
    source_count INTEGER NOT NULL DEFAULT 0,
    changes_json TEXT NOT NULL DEFAULT '[]',
    observation_from TEXT,
    observation_to TEXT,
    suggested_action TEXT NOT NULL DEFAULT 'watch',
    watchlist_match INTEGER NOT NULL DEFAULT 0,
    ai_summary_json TEXT,
    rules_version TEXT NOT NULL,
    run_id TEXT NOT NULL,
    computed_at TEXT NOT NULL,
    first_published_at TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_sigv3_lane_prio ON signals_v3(is_active, lane, priority_rank DESC);
CREATE INDEX IF NOT EXISTS idx_sigv3_product ON signals_v3(root_product);
CREATE INDEX IF NOT EXISTS idx_sigv3_cve ON signals_v3(cve_id);
CREATE INDEX IF NOT EXISTS idx_sigv3_expl ON signals_v3(exploitation_level);

CREATE VIRTUAL TABLE IF NOT EXISTS signals_v3_fts USING fts5(
    signal_key UNINDEXED,
    cve_id,
    title,
    title_plain,
    summary,
    root_vendor,
    root_product,
    downstream_vendors,
    cwes,
    sources,
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER IF NOT EXISTS signals_v3_ai AFTER INSERT ON signals_v3 BEGIN
    INSERT INTO signals_v3_fts(
        signal_key, cve_id, title, title_plain, summary,
        root_vendor, root_product, downstream_vendors, cwes, sources
    ) VALUES (
        new.signal_key,
        COALESCE(new.cve_id, ''),
        COALESCE(new.title, ''),
        COALESCE(new.title_plain, ''),
        COALESCE(new.summary, ''),
        COALESCE(new.root_vendor, ''),
        COALESCE(new.root_product, ''),
        COALESCE(new.downstream_vendors_json, ''),
        COALESCE(new.cwes_json, ''),
        COALESCE(new.sources_json, '')
    );
END;

CREATE TRIGGER IF NOT EXISTS signals_v3_ad AFTER DELETE ON signals_v3 BEGIN
    DELETE FROM signals_v3_fts WHERE signal_key = old.signal_key;
END;

CREATE TRIGGER IF NOT EXISTS signals_v3_au AFTER UPDATE ON signals_v3 BEGIN
    DELETE FROM signals_v3_fts WHERE signal_key = old.signal_key;
    INSERT INTO signals_v3_fts(
        signal_key, cve_id, title, title_plain, summary,
        root_vendor, root_product, downstream_vendors, cwes, sources
    ) VALUES (
        new.signal_key,
        COALESCE(new.cve_id, ''),
        COALESCE(new.title, ''),
        COALESCE(new.title_plain, ''),
        COALESCE(new.summary, ''),
        COALESCE(new.root_vendor, ''),
        COALESCE(new.root_product, ''),
        COALESCE(new.downstream_vendors_json, ''),
        COALESCE(new.cwes_json, ''),
        COALESCE(new.sources_json, '')
    );
END;

CREATE TABLE IF NOT EXISTS triage_decisions (
    signal_key TEXT PRIMARY KEY,
    state TEXT NOT NULL DEFAULT 'new',
    snooze_conditions_json TEXT NOT NULL DEFAULT '[]',
    snoozed_state_json TEXT NOT NULL DEFAULT '{}',
    note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signal_snapshots_v3 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    snapshot_date TEXT NOT NULL,
    signal_key TEXT NOT NULL,
    lane TEXT NOT NULL,
    priority_rank INTEGER NOT NULL,
    exploitation_level TEXT NOT NULL,
    impact_level TEXT NOT NULL,
    kev_state TEXT NOT NULL,
    epss_value REAL,
    has_verified_poc INTEGER NOT NULL DEFAULT 0,
    primary_sources_count INTEGER NOT NULL DEFAULT 0,
    rules_version TEXT NOT NULL,
    captured_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapv3_run_sig ON signal_snapshots_v3(run_id, signal_key);
CREATE INDEX IF NOT EXISTS idx_snapv3_sig_time ON signal_snapshots_v3(signal_key, captured_at);
CREATE INDEX IF NOT EXISTS idx_snapv3_date ON signal_snapshots_v3(snapshot_date);

CREATE TABLE IF NOT EXISTS run_manifests (
    run_id TEXT PRIMARY KEY,
    run_clock TEXT NOT NULL,
    rules_version TEXT NOT NULL,
    rules_hash TEXT NOT NULL,
    sources_manifest_json TEXT NOT NULL DEFAULT '{}',
    summary_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signal_ai_summaries (
    signal_key TEXT PRIMARY KEY,
    input_hash TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    title_plain_fr TEXT NOT NULL,
    summary_fr TEXT NOT NULL,
    why_now_fr TEXT NOT NULL,
    generated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domain_cooldowns (
    host TEXT PRIMARY KEY,
    cooldown_until TEXT NOT NULL,
    reason TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS source_health_runs (
    run_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    status TEXT NOT NULL,
    http_status INTEGER,
    cached_304 INTEGER NOT NULL DEFAULT 0,
    rate_limited INTEGER NOT NULL DEFAULT 0,
    items_fetched INTEGER NOT NULL DEFAULT 0,
    parse_errors INTEGER NOT NULL DEFAULT 0,
    avg_items_7d REAL,
    payload_hash TEXT,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    PRIMARY KEY(run_id, source_id)
);
CREATE INDEX IF NOT EXISTS idx_shr_source_time ON source_health_runs(source_id, finished_at DESC);
