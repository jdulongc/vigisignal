-- Migration 005 : Enrichissements IA non décisionnaires VigiSignal v3
-- 1) Champs opérationnels (exposure_check_fr, mitigation_fr) sur signal_ai_summaries
-- 2) Qualification IA des diffs silencieux d'avis éditeur (observation_diff_ai)
-- 3) Extraction structurée de secours avec citation verbatim (signal_ai_extractions)

ALTER TABLE signal_ai_summaries ADD COLUMN exposure_check_fr TEXT NOT NULL DEFAULT '';
ALTER TABLE signal_ai_summaries ADD COLUMN mitigation_fr TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS observation_diff_ai (
    obs_id INTEGER PRIMARY KEY,
    prev_obs_id INTEGER,
    source_id TEXT NOT NULL,
    external_id TEXT NOT NULL,
    category TEXT NOT NULL,
    label_fr TEXT NOT NULL,
    reason_fr TEXT NOT NULL,
    evidence_quote TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    generated_at TEXT NOT NULL,
    FOREIGN KEY(obs_id) REFERENCES observations(obs_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_obs_diff_ai_cat ON observation_diff_ai(category, generated_at DESC);

CREATE TABLE IF NOT EXISTS signal_ai_extractions (
    signal_key TEXT PRIMARY KEY,
    input_hash TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    vendor_fr TEXT,
    product_name TEXT,
    affected_versions TEXT,
    fixed_version TEXT,
    preconditions_fr TEXT,
    impact_hint_fr TEXT,
    evidence_quote TEXT NOT NULL,
    generated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sig_ai_ext_hash ON signal_ai_extractions(signal_key, input_hash);
