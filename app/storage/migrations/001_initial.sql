-- Migration 001 : Schéma cœur VigiSignal v2
CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sources_config (
    source_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    parser TEXT NOT NULL,
    url TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    ttl_seconds INTEGER NOT NULL DEFAULT 900,
    timeout_seconds INTEGER NOT NULL DEFAULT 15,
    weight REAL NOT NULL DEFAULT 1.0,
    config_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS http_cache (
    cache_key TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    etag TEXT,
    last_modified TEXT,
    content_hash TEXT,
    meta_json TEXT NOT NULL DEFAULT '{}',
    payload_text TEXT,
    fetched_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS source_circuit_breakers (
    source_id TEXT PRIMARY KEY,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'closed',
    opened_at TEXT,
    cooldown_until TEXT,
    last_error TEXT
);

CREATE TABLE IF NOT EXISTS source_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    status TEXT NOT NULL,
    http_status INTEGER,
    cached_304 INTEGER NOT NULL DEFAULT 0,
    items_fetched INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_source_runs_run_id ON source_runs(run_id);
CREATE INDEX IF NOT EXISTS idx_source_runs_source_id ON source_runs(source_id, id DESC);

CREATE TABLE IF NOT EXISTS raw_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id TEXT NOT NULL,
    external_id TEXT NOT NULL,
    cve_ids_json TEXT NOT NULL DEFAULT '[]',
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    published_at TEXT,
    modified_at TEXT,
    vendor_hint TEXT,
    product_hint TEXT,
    cvss_score REAL,
    cwes_json TEXT NOT NULL DEFAULT '[]',
    cpes_json TEXT NOT NULL DEFAULT '[]',
    purls_json TEXT NOT NULL DEFAULT '[]',
    tags_json TEXT NOT NULL DEFAULT '[]',
    raw_json TEXT NOT NULL DEFAULT '{}',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE(source_id, external_id)
);
CREATE INDEX IF NOT EXISTS idx_raw_items_source ON raw_items(source_id);
CREATE INDEX IF NOT EXISTS idx_raw_items_published ON raw_items(published_at DESC);

CREATE TABLE IF NOT EXISTS signals (
    signal_key TEXT PRIMARY KEY,
    cve_id TEXT,
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    score INTEGER NOT NULL DEFAULT 0,
    level TEXT NOT NULL DEFAULT 'Faible',
    emergence_score INTEGER NOT NULL DEFAULT 0,
    intrinsic_score INTEGER NOT NULL DEFAULT 0,
    is_pre_kev INTEGER NOT NULL DEFAULT 0,
    is_pre_nvd INTEGER NOT NULL DEFAULT 0,
    is_pre_certfr INTEGER NOT NULL DEFAULT 0,
    is_pre_cve INTEGER NOT NULL DEFAULT 0,
    in_kev INTEGER NOT NULL DEFAULT 0,
    in_certfr INTEGER NOT NULL DEFAULT 0,
    nvd_status TEXT,
    cvss_score REAL,
    epss_score REAL,
    epss_percentile REAL,
    epss_delta_7d REAL,
    epss_delta_30d REAL,
    epss_series_json TEXT NOT NULL DEFAULT '[]',
    ssvc_json TEXT NOT NULL DEFAULT '{}',
    cwes_json TEXT NOT NULL DEFAULT '[]',
    root_vendor TEXT,
    root_product TEXT,
    root_cpe TEXT,
    root_purl TEXT,
    attribution_source TEXT,
    downstream_vendors_json TEXT NOT NULL DEFAULT '[]',
    sources_json TEXT NOT NULL DEFAULT '[]',
    source_count INTEGER NOT NULL DEFAULT 0,
    has_poc INTEGER NOT NULL DEFAULT 0,
    has_nuclei INTEGER NOT NULL DEFAULT 0,
    has_active_exploitation INTEGER NOT NULL DEFAULT 0,
    age_days INTEGER NOT NULL DEFAULT 0,
    age_decay_applied INTEGER NOT NULL DEFAULT 0,
    reactivated_legacy INTEGER NOT NULL DEFAULT 0,
    watchlist_match INTEGER NOT NULL DEFAULT 0,
    score_breakdown_json TEXT NOT NULL DEFAULT '{}',
    first_published_at TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_signals_score ON signals(score DESC);
CREATE INDEX IF NOT EXISTS idx_signals_level ON signals(level);
CREATE INDEX IF NOT EXISTS idx_signals_root_vendor ON signals(root_vendor);
CREATE INDEX IF NOT EXISTS idx_signals_root_product ON signals(root_product);

CREATE TABLE IF NOT EXISTS signal_components (
    signal_key TEXT NOT NULL,
    root_vendor TEXT NOT NULL,
    root_product TEXT NOT NULL,
    cpe TEXT,
    purl TEXT,
    ecosystem TEXT,
    PRIMARY KEY(signal_key, root_vendor, root_product),
    FOREIGN KEY(signal_key) REFERENCES signals(signal_key) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS signal_downstream_vendors (
    signal_key TEXT NOT NULL,
    vendor TEXT NOT NULL,
    source_id TEXT NOT NULL,
    advisory_url TEXT,
    first_seen_at TEXT NOT NULL,
    PRIMARY KEY(signal_key, vendor, source_id),
    FOREIGN KEY(signal_key) REFERENCES signals(signal_key) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS vendor_clusters (
    cluster_key TEXT PRIMARY KEY,
    cluster_type TEXT NOT NULL,
    name TEXT NOT NULL,
    signal_count_7d INTEGER NOT NULL DEFAULT 0,
    signal_count_30d INTEGER NOT NULL DEFAULT 0,
    avg_score REAL NOT NULL DEFAULT 0.0,
    max_score INTEGER NOT NULL DEFAULT 0,
    imminent_count INTEGER NOT NULL DEFAULT 0,
    velocity_ratio REAL NOT NULL DEFAULT 0.0,
    top_signals_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS watchlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    pattern TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
