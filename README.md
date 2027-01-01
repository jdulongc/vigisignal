# VigiSignal v3 — Veille globale des signaux faibles

Réécriture complète de VigiSignal à partir de [l'audit critique](docs/audit_vigisignal.md) et des décisions d'architecture validées :

- **Veille globale CTI** : 3 files explicites (**🟠 Signal précoce** par défaut, **🔴 Confirmé exploité**, **⚪ Contexte**).
- **2 dimensions lisibles** (plus d'inventaire/assets requis) :
  - **Exploitation** : `confirmed | likely | poc | none | unknown` (uniquement depuis des preuves structurées ; zéro regex naïve).
  - **Impact** : `critical | high | medium | low | unknown` (vecteur CVSS, nature de la faille, CWE).
  - **Confiance** pondérée par la fiabilité (`reliability`) des sources **primaires** indépendantes (séparées des **relais**).
- **Vérité des données** :
  - Catalogue **CISA KEV complet** (table `kev_catalog`, plus aucune troncature à 80).
  - **EPSS CSV quotidien complet** (`epss_scores-current.csv.gz` + backfill J-7/J-30) stocké localement dans `epss_history` avec deltas par **date calendaire** et détection de changement de modèle.
  - **Observations append-only** N:N (`observations` + `observation_cves`, sans plafond à 5 CVE et sans contamination croisée de bulletins multi-CVE) avec **diff automatique** des avis éditeur modifiés.
  - **Statuts tri-état** (`oui / non / ? inconnu`) + bandeaux globaux si une source de référence est périmée (> 24 h) ou en 429.
  - **Purge des zombies** (`is_active = 0` hors fenêtre active) + `run_manifest` reproductible (`python3 -m app.cli replay --run-id …`).
- **Sécurité** :
  - Anti-XSS (échappement strict des snippets FTS5, JSON embarqué `\u003c/\u003e/\u0026`, CSP stricte, zéro `onclick` inline).
  - Anti-SSRF (`allowed_hosts` exact par source, blocage IP privées/link-local/loopback, redirections revalidées).
  - API durcie : bind `127.0.0.1` par défaut, jeton `VIGISIGNAL_API_TOKEN` pour mutations distantes, création/édition d'URL de source supprimée, cooldown anti-DoS sur `/api/v3/collect`, **zéro watchlist privée** dans l'export statique public.
  - Secrets webhooks lus **uniquement** via variables d'environnement ; alertes uniquement sur **transition d'état**.
- **LLM gratuit optionnel & isolé** : `GEMINI_API_KEY`, `GROQ_API_KEY` ou `VIGISIGNAL_ENABLE_GH_MODELS=1` (résumé vulgarisé FR mis en cache, encadrement anti-prompt-injection, jamais de décision ni de score).

## Commandes

```bash
python3 -m app.cli collect                  # Collecte asynchrone complète v3
python3 -m app.cli collect --force --no-llm # Sans cache ni LLM
python3 -m app.cli replay --run-id <ID>     # Rejeu déterministe d'un run passé
python3 -m app.cli export-static --output dist/
python3 -m app.cli alert --dry-run          # Alertes sur transition (env vars uniquement)
python3 -m app.cli serve --host 127.0.0.1 --port 8000
python3 -m pytest -v
```

## Variables d'environnement principales

- `VIGISIGNAL_API_TOKEN` : jeton requis sur les mutations HTTP (`POST/PATCH/DELETE`).
- `NVD_API_KEY`, `GITHUB_TOKEN` : quotas étendus (optionnel).
- `OPENROUTER_API_KEY` (modèles gratuits `:free` / `openrouter/free`, configurable via `OPENROUTER_MODEL`), `GEMINI_API_KEY` / `GROQ_API_KEY` / `VIGISIGNAL_ENABLE_GH_MODELS=1` : résumés IA gratuits isolés (optionnel).
- `VIGISIGNAL_SLACK_WEBHOOK`, `VIGISIGNAL_TEAMS_WEBHOOK`, `VIGISIGNAL_DISCORD_WEBHOOK`, `VIGISIGNAL_GENERIC_WEBHOOK` : alertes sur transition uniquement.
