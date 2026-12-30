# VigiSignal v2

**VigiSignal v2** est une application française de veille des vulnérabilités orientée **détection précoce des signaux faibles**, conçue pour anticiper l'arrivée et l'exploitation des vulnérabilités **avant leur passage dans CISA KEV ou le CERT-FR**.

## Nouveautés majeures de la v2

1. **Collecte asynchrone résiliente (`httpx` + HTTP/2)** :
   - Cache conditionnel HTTP (`ETag` / `If-Modified-Since` → `304 Not Modified`) et TTL local persistés en base SQLite.
   - Retry avec *backoff* exponentiel, sémaphores par domaine et *circuit breaker* par source.
   - Optimisation dédiée **Microsoft MSRC CVRF** (vérification de `CurrentReleaseDate` avant téléchargement du document mensuel JSON).
   - Catalogue déclaratif `config/sources.yaml` + surcharge dynamique via API (`/api/sources`).
   - **34 sources actives** : les 27 sources v1 + **7 nouvelles sources précoces** (`zdi_upcoming`, `zdi_published`, `oss_security`, `circl_sightings`, `nuclei_templates`, `exploit_db`, `cvelist_v5`) + enrichissement **OSV.dev (PURL)** (+ `poc_in_github` activable).
2. **Précision & anti-bruit** :
   - Séparation explicite **composant racine (PURL / CPE 2.3 / dictionnaire transverse)** vs **éditeurs impactés en aval**.
   - **Décroissance temporelle sur les vieilles CVE (> 180 j)** rééditées sans preuve de réactivation récente ; détection automatique des **anciennes CVE réactivées**.
   - Anti-double-comptage de la preuve d'armement entre SSVC, Exploit-DB, Nuclei et CIRCL Sightings.
   - **Snapshots quotidiens** : delta entre deux collectes et calcul du **délai d'avance réel** entre autorités (PSIRT / ZDI / ENISA EUVD vs NVD / CISA KEV / CERT-FR).
3. **Stockage propre & recherche plein texte** :
   - SQLite en mode **WAL** avec clés étrangères et migrations SQL versionnées (`app/storage/migrations/`).
   - Index plein texte **SQLite FTS5** (BM25, gestion des accents français et échappement des CVE).
4. **Mode 100 % autonome gratuit & Alerting SOC** :
   - `python3 -m app.cli export-static --output dist/` génère `index.html` (autonome hors-ligne), `synthese_vigisignal.md`, `synthese_vigisignal.pdf` (Chrome headless) et `imminent.xml` (flux RSS).
   - Alerting dédupliqué **Slack / Teams / Discord / webhook JSON** via `alert_deliveries`.
   - Workflow clé en main `.github/workflows/vigisignal-pages.yml` (cron 6 h + GitHub Pages).

## Démarrage rapide

```bash
pip install -r requirements.txt

# 1. Appliquer les migrations et vérifier l'installation
python3 -m app.cli migrate
python3 -m app.cli doctor

# 2. Exécuter une collecte live
python3 -m app.cli collect

# 3. Lancer le serveur web + API FastAPI
python3 -m app.cli serve --host 0.0.0.0 --port 8000

# 4. Générer le kit autonome gratuit (HTML offline + Markdown + PDF + RSS)
python3 -m app.cli export-static --output dist/

# 5. Diffuser les alertes (avec déduplication)
python3 -m app.cli alert --min-score 70 --dry-run
```

## Tests

```bash
pytest -v
```
