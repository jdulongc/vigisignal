-- Migration 004 : Synthèse exécutive IA de mise à jour & compteur de quota journalier LLM

CREATE TABLE IF NOT EXISTS exec_summaries (
    run_id TEXT PRIMARY KEY,
    input_hash TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    headline_fr TEXT NOT NULL,
    overview_fr TEXT NOT NULL,
    whats_new_json TEXT NOT NULL DEFAULT '[]',
    watch_focus_fr TEXT NOT NULL DEFAULT '',
    generated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_exec_sum_time ON exec_summaries(generated_at DESC);
CREATE INDEX IF NOT EXISTS idx_exec_sum_hash ON exec_summaries(input_hash);

CREATE TABLE IF NOT EXISTS llm_usage_daily (
    usage_date TEXT PRIMARY KEY,
    calls_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);
