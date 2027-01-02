-- Migration 006 : FinOps IA (coûts exacts, tokens, solde OpenRouter) & 4 nouvelles briques IA non décisionnaires

-- 1) Journal détaillé de chaque appel LLM (coût USD exact OpenRouter ou estimé)
CREATE TABLE IF NOT EXISTS llm_call_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    called_at TEXT NOT NULL,
    usage_date TEXT NOT NULL,
    run_id TEXT,
    task_type TEXT NOT NULL,
    signal_key TEXT,
    provider TEXT NOT NULL,
    model_requested TEXT NOT NULL,
    model_used TEXT NOT NULL,
    status TEXT NOT NULL,
    http_status INTEGER,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    cached_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    cost_source TEXT NOT NULL DEFAULT 'estimated',
    latency_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_llm_logs_date ON llm_call_logs(usage_date);
CREATE INDEX IF NOT EXISTS idx_llm_logs_called ON llm_call_logs(called_at DESC);
CREATE INDEX IF NOT EXISTS idx_llm_logs_task ON llm_call_logs(task_type);
CREATE INDEX IF NOT EXISTS idx_llm_logs_run ON llm_call_logs(run_id);

-- 2) Synthèse FinOps par run (appels effectués, cache hits, coût réel, économies estimées)
CREATE TABLE IF NOT EXISTS llm_run_finops (
    run_id TEXT PRIMARY KEY,
    recorded_at TEXT NOT NULL,
    calls_made INTEGER NOT NULL DEFAULT 0,
    cache_hits INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    estimated_saved_usd REAL NOT NULL DEFAULT 0.0
);
CREATE INDEX IF NOT EXISTS idx_llm_run_finops_time ON llm_run_finops(recorded_at DESC);

-- 3) Instantanés de solde / usage OpenRouter (AUCUN label ni fragment de clé stocké)
CREATE TABLE IF NOT EXISTS llm_account_snapshots (
    captured_at TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    is_free_tier INTEGER,
    key_usage_total_usd REAL,
    key_usage_daily_usd REAL,
    key_usage_weekly_usd REAL,
    key_usage_monthly_usd REAL,
    key_limit_usd REAL,
    key_limit_remaining_usd REAL,
    credits_total_usd REAL,
    credits_used_usd REAL,
    credits_remaining_usd REAL
);

-- 4) Track 4 : Détection IA des contradictions multi-sources
CREATE TABLE IF NOT EXISTS signal_ai_contradictions (
    signal_key TEXT PRIMARY KEY,
    input_hash TEXT NOT NULL,
    has_contradiction INTEGER NOT NULL DEFAULT 0,
    severity TEXT NOT NULL DEFAULT 'none',
    summary_fr TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '[]',
    sources_compared_json TEXT NOT NULL DEFAULT '[]',
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    generated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sig_ai_contra_hash ON signal_ai_contradictions(signal_key, input_hash);

-- 5) Track 5 : Corrélation IA de campagnes thématiques
CREATE TABLE IF NOT EXISTS ai_campaigns (
    run_id TEXT PRIMARY KEY,
    input_hash TEXT NOT NULL,
    campaigns_json TEXT NOT NULL DEFAULT '[]',
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    generated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_campaigns_time ON ai_campaigns(generated_at DESC);
CREATE INDEX IF NOT EXISTS idx_ai_campaigns_hash ON ai_campaigns(input_hash);

-- 6) Track 6 : Fiches d'action SOC / détection sourcées verbatim
CREATE TABLE IF NOT EXISTS signal_ai_playbooks (
    signal_key TEXT PRIMARY KEY,
    input_hash TEXT NOT NULL,
    version_check_fr TEXT NOT NULL DEFAULT '',
    detection_hints_json TEXT NOT NULL DEFAULT '[]',
    remediation_steps_json TEXT NOT NULL DEFAULT '[]',
    evidence_quote TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    generated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sig_ai_play_hash ON signal_ai_playbooks(signal_key, input_hash);

-- 7) Track 7 : Synthèse hebdomadaire RSSI / COMEX
CREATE TABLE IF NOT EXISTS weekly_rssi_briefs (
    iso_week TEXT PRIMARY KEY,
    input_hash TEXT NOT NULL,
    posture_level TEXT NOT NULL,
    headline_fr TEXT NOT NULL,
    executive_summary_fr TEXT NOT NULL,
    top_risks_json TEXT NOT NULL DEFAULT '[]',
    strategic_actions_json TEXT NOT NULL DEFAULT '[]',
    kpi_snapshot_json TEXT NOT NULL DEFAULT '{}',
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    generated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_weekly_rssi_time ON weekly_rssi_briefs(generated_at DESC);
