-- Migration 002 : Snapshots, timeline des délais d'avance, alerting dédupliqué & FTS5
CREATE TABLE IF NOT EXISTS signal_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    snapshot_date TEXT NOT NULL,
    signal_key TEXT NOT NULL,
    score INTEGER NOT NULL,
    level TEXT NOT NULL,
    epss_score REAL,
    source_count INTEGER NOT NULL DEFAULT 0,
    in_kev INTEGER NOT NULL DEFAULT 0,
    in_certfr INTEGER NOT NULL DEFAULT 0,
    root_product TEXT,
    captured_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapshots_run_signal ON signal_snapshots(run_id, signal_key);
CREATE INDEX IF NOT EXISTS idx_snapshots_date_signal ON signal_snapshots(snapshot_date, signal_key);

CREATE TABLE IF NOT EXISTS source_sightings_timeline (
    signal_key TEXT NOT NULL,
    source_id TEXT NOT NULL,
    source_category TEXT NOT NULL,
    published_at TEXT,
    first_seen_at TEXT NOT NULL,
    PRIMARY KEY(signal_key, source_id)
);
CREATE INDEX IF NOT EXISTS idx_timeline_signal ON source_sightings_timeline(signal_key);

CREATE TABLE IF NOT EXISTS alert_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel TEXT NOT NULL,
    target_hash TEXT NOT NULL,
    signal_key TEXT NOT NULL,
    alert_level TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    response_code INTEGER,
    sent_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_dedup
    ON alert_deliveries(channel, target_hash, signal_key, alert_level, content_hash);

-- Index plein texte FTS5 (BM25 + normalisation des accents français)
CREATE VIRTUAL TABLE IF NOT EXISTS signals_fts USING fts5(
    signal_key UNINDEXED,
    cve_id,
    title,
    summary,
    root_vendor,
    root_product,
    downstream_vendors,
    cwes,
    sources,
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER IF NOT EXISTS signals_ai AFTER INSERT ON signals BEGIN
    INSERT INTO signals_fts(
        signal_key, cve_id, title, summary,
        root_vendor, root_product, downstream_vendors, cwes, sources
    ) VALUES (
        new.signal_key,
        COALESCE(new.cve_id, ''),
        COALESCE(new.title, ''),
        COALESCE(new.summary, ''),
        COALESCE(new.root_vendor, ''),
        COALESCE(new.root_product, ''),
        COALESCE(new.downstream_vendors_json, ''),
        COALESCE(new.cwes_json, ''),
        COALESCE(new.sources_json, '')
    );
END;

CREATE TRIGGER IF NOT EXISTS signals_ad AFTER DELETE ON signals BEGIN
    DELETE FROM signals_fts WHERE signal_key = old.signal_key;
END;

CREATE TRIGGER IF NOT EXISTS signals_au AFTER UPDATE ON signals BEGIN
    DELETE FROM signals_fts WHERE signal_key = old.signal_key;
    INSERT INTO signals_fts(
        signal_key, cve_id, title, summary,
        root_vendor, root_product, downstream_vendors, cwes, sources
    ) VALUES (
        new.signal_key,
        COALESCE(new.cve_id, ''),
        COALESCE(new.title, ''),
        COALESCE(new.summary, ''),
        COALESCE(new.root_vendor, ''),
        COALESCE(new.root_product, ''),
        COALESCE(new.downstream_vendors_json, ''),
        COALESCE(new.cwes_json, ''),
        COALESCE(new.sources_json, '')
    );
END;
