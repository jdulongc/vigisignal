# Audit VigiSignal v2 — diagnostic avant réécriture

> [!NOTE]
> Audit réalisé sur tout le dépôt (`app/`, `config/`, `tests/`, workflow GitHub). Chaque constat cite le fichier et la fonction. Les effets annoncés ont été vérifiés dans le code, et certains par un test rapide (ex. la regex « exploited »).

---

## 0. Le minimum à savoir (glossaire pour débuter)

| Terme | En une phrase | Pourquoi ça compte ici |
|---|---|---|
| **CVE** | L'identifiant unique d'une faille (`CVE-2026-12345`). | C'est la clé de regroupement du moteur. |
| **CVSS** (0–10) | La **gravité théorique** si la faille est exploitée. | Élevé ≠ urgent : beaucoup de CVSS 9.8 ne sont jamais exploitées. |
| **EPSS** (0–100 %) | La **probabilité** (modèle FIRST.org) qu'une faille soit exploitée dans les 30 jours. | Une hausse rapide de l'EPSS est un vrai signal faible. |
| **KEV** (CISA) | Le catalogue américain des failles **dont l'exploitation réelle est confirmée**. | « Pré-KEV » = on cherche à détecter **avant** l'entrée dans ce catalogue. |
| **PoC** | *Proof of Concept* : du code public qui démontre la faille. | Ça abaisse fortement la barrière d'exploitation, mais il existe beaucoup de faux PoC. |
| **Nuclei template** | Un script de scan automatisé pour une faille. | Signe de scans de masse imminents. |
| **PSIRT / éditeur** | L'équipe sécurité d'un éditeur (Cisco, Fortinet…). | Elle publie souvent en premier, parfois avant la CVE. |
| **CERT-FR / NVD** | L'autorité française / la base américaine qui analyse les CVE. | Ce sont des sources de référence, souvent **en retard**. |
| **SSVC** | Arbre de décision CISA (exploitation : none/poc/active ; automatisable ; impact). | Plus actionnable que CVSS. |
| **CPE / PURL** | Identifiants normalisés d'un produit ou d'un paquet logiciel. | Ils servent à savoir **si ça me concerne**. |

**Idée clé pour la suite** : une bonne priorisation répond à **3 questions distinctes**. Aujourd'hui VigiSignal les fond dans un seul score de 0 à 100 :
1. **Est-ce exploité, ou sur le point de l'être ?** (probabilité : KEV, EPSS, PoC, scans)
2. **Est-ce grave si ça arrive ?** (impact : CVSS, type de faille, pré-authentification)
3. **Est-ce que ça me concerne ?** (pertinence : mon parc, mes versions, mon exposition)

---

## 1. Top 5 irritants / failles logiques (par impact réel)

### #1 — Le statut « Pré-KEV » est faux pour l'immense majorité des CVE
- **Code** : `parse_cisa_kev` ([parsers.py L235-241](../app/collectors/parsers.py#L235-L241)) ne garde que les **80 entrées KEV les plus récentes** (`max_items: 80`) sur plus de 1 000. De plus, `load_all_raw_items(max_age_days=45)` ne recharge que 45 jours.
- **Effet** : toute CVE entrée dans KEV avant ces 80 dernières est calculée `in_kev=False`, donc `is_pre_kev=True` ([collector_service.py L676-677](../app/services/collector_service.py#L676-L677)). Elle touche alors le bonus « EPSS très élevé **hors KEV** » (+10) ([scoring.py L533-542](../app/domain/scoring.py#L533-L542)).
- **Impact opérationnel** : la promesse centrale de l'outil (anticiper KEV) est **inversée**. Des failles exploitées depuis des mois remontent comme « signaux précoces ». Cela fait perdre la confiance de l'analyste dès la première vérification manuelle.

### #2 — Détection d'« exploitation active » massivement faussement positive
- **Code** : la regex `\bexploited|exploitation active|in the wild\b` dans `parse_rss_generic` ([parsers.py L185](../app/collectors/parsers.py#L185)). Vérifié : elle matche *« could be exploited by a remote attacker »*, *« not aware of this being exploited »* et *« No known exploitation in the wild »*.
- **Cascade** : le tag `active_exploitation` donne `has_active_exploitation` ([collector_service.py L686](../app/services/collector_service.py#L686)), soit **+13 pts d'armement**. Il compte aussi comme **preuve de réactivation**, ce qui **annule la décroissance d'âge** ([scoring.py L692-700](../app/domain/scoring.py#L692-L700)). Presque tous les avis CERT/éditeurs emploient la formule « could be exploited ».
- **Aggravant** : MSRC mappe « *Publicly disclosed: yes* » vers `poc` ([parsers.py L606-607](../app/collectors/parsers.py#L606-L607)). Une faille divulguée n'a pas forcément de code d'exploitation.
- **Impact** : le badge « Exploit. active » perd toute valeur. C'est la source n°1 de fatigue d'alerte.

### #3 — L'axe « avance temporelle » récompense *toute* CVE neuve (bruit structurel)
- `is_pre_nvd` donne **+7** dès que le statut NVD vaut « Received / Awaiting Analysis » ([scoring.py L498-503, L645-647](../app/domain/scoring.py#L498-L503)). C'est l'état **par défaut** de quasiment toutes les CVE récentes, vu le retard chronique de la NVD.
- `cvelist_v5` est une « source précoce » (**+5**) ([scoring.py L89-95, L648-653](../app/domain/scoring.py#L648-L653)). Or c'est simplement le registre où **toutes** les CVE sont publiées ou mises à jour.
- `is_pre_certfr` ajoute **+4** dès qu'un autre axe est positif ([L655-657](../app/domain/scoring.py#L655-L657)), ce qui arrive presque toujours (un CVSS ≥ 7,5 suffit).
- La « convergence multi-organisations » mesure l'**écho**, pas la précocité. Une CVE Linux relayée par NVD, CIRCL, ENISA, les distributions et le BSI obtient le maximum, sans aucun signal d'exploitation.
- **Impact** : une CVE banale récente démarre à environ 16/116 « d'avance » sans rien de précoce. Les seuils (22/40/58) ne séparent donc plus le signal du bruit.

### #4 — Contamination croisée et « zombies » : l'état affiché n'est pas l'état réel
- **Éclatement par bulletin** : un avis multi-CVE est rattaché à ses 5 **premières** CVE seulement ([collector_service.py L383-387](../app/services/collector_service.py#L383-L387)). Les suivantes sont **perdues**. Les 5 CVE rattachées **héritent des tags et du texte** du bulletin : un « RCE » ou un « exploited » dans un USN Ubuntu contamine les 5 CVE. Le titre affiché est celui du résumé le plus long ([L569-580](../app/services/collector_service.py#L569-L580)), parfois celui d'une autre faille.
- **Zombies** : la table `signals` n'est **jamais purgée** (aucun `DELETE FROM signals`). Un signal qui sort de la fenêtre de 45 jours garde indéfiniment son dernier score et son niveau « Imminent ». Il reste dans `/api/signals`, dans les alertes et dans l'export statique.
- **Troncatures silencieuses** : NVD `results_per_page: 200` sans pagination ([sources.yaml L78-79](../config/sources.yaml#L68-L79)), alors que des milliers de CVE sont modifiées sur 7 jours. EPSS est plafonné à 320 CVE, Vulnrichment/OSV à 60 ([config.py](../app/config.py)). Une CVE non enrichie affiche « n/a » mais est **scorée comme EPSS = 0**.
- **Impact** : l'analyste ne peut pas savoir si « pas de signal » veut dire « rien » ou « pas regardé ».

### #5 — Sécurité de l'outil : XSS stocké + API sans authentification (SSRF)
- **XSS** : `renderSignalsTable` injecte `s.search_snippet` **sans échappement** ([dashboard.html L824](../app/web/templates/dashboard.html#L824)). Ce snippet FTS5 est construit à partir du **titre brut des flux externes** ([repositories.py `search_signals_fts`](../app/storage/repositories.py#L760-L783)). Un titre de post oss-security ou Exploit-DB du type `<img src=x onerror=…>` s'exécute dès qu'on fait une recherche.
- **Export statique** : `.replace("</script>", …)` ([static_exporter.py L70](../app/reporting/static_exporter.py#L65-L72)) ne couvre ni `</SCRIPT>` ni `</script >`. On peut donc sortir du bloc `<script>`.
- **API ouverte** : aucune authentification ([routes.py](../app/api/routes.py)), et le README propose `--host 0.0.0.0`. `POST /api/sources` accepte **n'importe quelle URL**, et le client suit les redirections (`follow_redirects=True`, [http_client.py L72-78](../app/collectors/http_client.py#L72-L78)) sans filtrer les IP privées : c'est une **SSRF** (accès au réseau interne, `169.254.169.254`…). `POST /api/collect` permet de déclencher des collectes en boucle (DoS, bannissement par les API tierces).
- **Fuite d'information** : l'export statique publié sur GitHub Pages contient la **watchlist** ([static_exporter.py L61](../app/reporting/static_exporter.py#L61)). La watchlist, c'est la liste de **vos technologies** : une carte de ciblage offerte à un attaquant si le site est public.

---

## 2. Audit détaillé par axe

### Axe 1 — Pertinence & logique métier

| # | Constat | Risque | Recommandation | Effort |
|---|---|---|---|---|
| 1.1 | Un seul score additif de 0 à 100 mélange probabilité, impact et écho ([`compute_signal_score`](../app/domain/scoring.py#L428-L773)). Il compte 8 axes, des plafonds, une normalisation /116, un plafond souple et une hystérésis. | Impossible à expliquer en 5 s. Chaque correctif (S1…S11) ajoute une rustine, et l'effet de seuil est imprévisible. | Remplacer par **3 dimensions lisibles** (Exploitation / Impact / Pertinence), plus un **statut de décision** à la SSVC : arbre de règles explicites, pas une somme pondérée. Garder un score de tri secondaire. | L |
| 1.2 | KEV tronqué à 80 entrées et fenêtre de 45 jours (#1). | Faux « pré-KEV ». | Ingérer **tout** le catalogue KEV dans une table dédiée `kev_catalog` (cve, date_added, ransomware), indépendante des `raw_items`. Même logique pour l'appartenance CERT-FR. | S |
| 1.3 | Regex « exploited » naïve (#2), MSRC « publicly disclosed » pris pour un PoC. | Faux positifs massifs. | N'accepter l'exploitation active que depuis des **sources structurées** (KEV, MSRC `Exploited:Yes`, EUVD `exploitedSince`, CIRCL sighting `exploited`, CERT-FR *alerte*). Le texte libre devient un indice faible (« mention ») qui ne donne pas de points d'armement. | S |
| 1.4 | Points « pré-NVD », « cvelist_v5 » et « pré-CERT-FR » quasi universels (#3). | Plancher de bruit d'environ 16 pts. | Supprimer ces points. « Pré-X » devient un **contexte affiché**, pas un bonus. La précocité se mesure comme *« signal fort observé AVANT KEV/CERT-FR »*, pas comme *« absent de KEV »*. | S |
| 1.5 | La convergence compte des organisations qui se recopient (NVD, CIRCL, ENISA, distributions, CERT nationaux). | Récompense la popularité. | Distinguer **sources primaires** (éditeur, chercheur, ZDI, sighting terrain) et **relais**. Seules les primaires et les signaux d'armement comptent, et une **accélération** (n nouvelles orgs en 72 h) pèse plus qu'un total. | M |
| 1.6 | EPSS Δ7j calculé par index (`len-8`) en supposant une série quotidienne sans trou ([enrichment.py L53-59](../app/collectors/enrichment.py#L53-L59)). Δ30j = premier point de la série. `model_version` lu au niveau racine de la réponse (clé probablement absente) : la neutralisation S7 ne se déclenche sans doute jamais. | Faux deltas dès qu'il manque un jour. Saut artificiel lors d'un changement de modèle EPSS. | Calculer les deltas **par date** (valeur à J-7 la plus proche). **Stocker l'historique EPSS localement** (table `epss_history`) au lieu de dépendre de la série renvoyée. Détecter un changement de modèle par saut global de distribution (médiane de tous les Δ). | M |
| 1.7 | Priorisation de l'enrichissement circulaire ([collector_service.py L406-450](../app/services/collector_service.py#L406-L450)) : on enrichit d'abord ce qui a déjà beaucoup de sources ou est déjà dans KEV. | Les vraies CVE « silencieuses » (une seule source, EPSS qui monte) ne sont jamais enrichies, donc jamais détectées. C'est l'inverse du but « signal faible ». | EPSS : l'API accepte de gros lots et le fichier CSV quotidien complet (~250 000 CVE) est téléchargeable. **Enrichir toutes les CVE** une fois par jour via ce fichier. | S |
| 1.8 | Rattachement aux 5 premières CVE et contamination de texte (#4). | Perte de CVE, tags erronés. | Modèle **Observation → CVE** (N:N) où chaque observation garde son texte propre. Les tags issus d'un texte multi-CVE sont marqués `scope=bulletin` et ne comptent pas comme preuve spécifique. | M |
| 1.9 | `has_active_exploitation = in_kev_raw or …` : la branche « Référencée KEV = 8 pts » est morte (toujours 13), et une CVE KEV ne décroît **jamais**. | Les vieilles KEV saturent le haut du classement, alors qu'elles relèvent de la gestion de patch, pas de la veille précoce. | Sortir les CVE déjà en KEV du classement « signal faible » : elles vont dans une **file « Confirmé exploité »** séparée. | S |
| 1.10 | Biais temporels : `datetime.now()` appelé à plusieurs endroits (`_is_recent`, `_build_nvd_url`, `load_all_raw_items`, `record_snapshots`) au lieu d'un `now` unique par run. | Non-reproductible. Petits décalages aux bornes des fenêtres. | Un seul `run_clock` injecté partout. | S |
| 1.11 | Les poids `weight` de `sources.yaml` ne sont **utilisés nulle part** dans le scoring. | Configuration trompeuse : l'utilisateur croit régler quelque chose. | Soit les brancher (fiabilité de la source), soit les supprimer. | S |

### Axe 2 — Information affichée (hiérarchie & explicabilité)

| # | Constat | Risque | Recommandation | Effort |
|---|---|---|---|---|
| 2.1 | Une ligne de tableau affiche score, niveau, « Émerg. X · Intr. Y », CVSS, EPSS, Δ7j, jusqu'à 8 tags, racine, attribution, aval et sources ([dashboard.html L806-832](../app/web/templates/dashboard.html#L806-L832)). | Environ 15 informations par ligne, sans réponse à « pourquoi maintenant ? ». | Carte en 4 lignes : **Quoi** (produit + type de faille en clair) / **Pourquoi maintenant** (ce qui a changé) / **Confiance** / **Action**. | M |
| 2.2 | Aucun **delta par signal** : le « delta vs run précédent » n'existe qu'au niveau global (onglet Nouveautés). | L'analyste relit tout à chaque passage. | Puces de changement sur chaque carte : `NOUVEAU`, `EPSS +12 pts`, `+1 PoC`, `entré KEV`, `niveau ↑`. | M |
| 2.3 | « Pré-KEV » et « Pré-CERT-FR » sont affichés comme des **badges positifs**, alors qu'ils signifient « absent de ». | Lecture trompeuse : un débutant lit « alerte précoce ». | Remplacer par un **statut tri-état** : `KEV : non / oui (date) / inconnu (flux KO)`. | S |
| 2.4 | Le badge « Exploit. active » est peu fiable (#2), et aucune **provenance** n'est montrée. | Fausse certitude. | Chaque affirmation affiche sa source et son lien (« Exploitée — source : CISA KEV, 2026-12-28 »). | S |
| 2.5 | La modale n'affiche que des `source_id` (`ubuntu_usn, nvd_api`), **sans lien vers l'avis d'origine**. Les URL sont pourtant stockées dans `raw_items.url`. | Impossible de vérifier, donc aucune confiance. | Section « Preuves » : une ligne par observation (source, date, extrait, lien). | S |
| 2.6 | Les scores `emergence_score` et `intrinsic_score` sont normalisés sur des bases différentes (/82 et /34) et n'ont pas de légende. | Ambigus. | Les supprimer de la vue principale. | S |
| 2.7 | Synthèse exécutive, heatmaps, matrice 6 dimensions, trajectoires : 7 onglets ([dashboard.html L230-237](../app/web/templates/dashboard.html#L230-L237)). | Beaucoup d'effort de rendu pour peu d'aide à la décision. C'est la cause principale de votre « je ne comprends pas ». | Garder 3 écrans : **À trier**, **Détail**, **Santé & mesure**. Les graphiques passent dans un onglet « Tendances » secondaire. | M |
| 2.8 | La « posture » et le « plan d'action SOC » sont générés par des règles génériques ([brief_service.py](../app/services/brief_service.py)). | Recommandations non contextualisées. | Ne générer d'action que pour les signaux **liés au parc**. | M |

### Axe 3 — UX & ergonomie de triage

| # | Constat | Risque | Recommandation | Effort |
|---|---|---|---|---|
| 3.1 | Tri par défaut = score, gonflé par le bruit (#3) et les zombies (#4). | Le haut de liste est pollué. | Tri par défaut = **« changé depuis ma dernière visite » puis priorité**. Le curseur « dernière visite » est stocké. | S |
| 3.2 | Pas de groupement par produit ni par famille. Les clusters sont dans un autre onglet, sans lien vers les signaux. | Dix CVE Chrome = dix lignes. | Groupement repliable par **produit racine** (« Chrome — 7 CVE, 1 PoC »). | M |
| 3.3 | Aucune action de triage : ni statut, ni note, ni snooze. | L'outil n'a pas de mémoire : on retrie les mêmes signaux tous les jours. | Actions `Pertinent` / `Bruit` / `Pas concerné` / `Snooze jusqu'à changement` / `Assigner`. | M |
| 3.4 | Les états dégradés sont enfouis dans l'onglet Sources. Une panne KEV ou NVD ne change rien à l'affichage des signaux (le tri-état est calculé puis **perdu** : `signals.in_kev` stocke le booléen brut). | L'analyste prend une décision sur des données périmées sans le savoir. | **Bandeau global** quand une source de référence est périmée, et marqueur « ? » sur les champs concernés. | S |
| 3.5 | Recherche et filtres en mode statique : filtrage client limité à 480 signaux. En mode serveur : aller-retour API sans pagination visible. | Volume élevé non géré. | Pagination et filtres à facettes (produit, statut, source, « lié à mon parc »). | M |
| 3.6 | Clic sur une ligne → modale qui remplace le contexte, sans navigation clavier ni URL partageable. | Perte de contexte, pas de partage avec un collègue. | Panneau latéral (maître/détail), URL `#/signal/CVE-…`, raccourcis `j/k/e/s`. | M |

### Axe 4 — Architecture, contextualisation & maintenabilité

| # | Constat | Risque | Recommandation | Effort |
|---|---|---|---|---|
| 4.1 | `CollectorService.run_collection` (~500 lignes, [collector_service.py L351-850](../app/services/collector_service.py#L351-L850)) fait ingestion, regroupement, priorisation, enrichissement, agrégation, attribution, clustering, scoring et persistance. Des listes de `source_id` sont codées en dur à 5 endroits (collector, scoring, analytics, attribution). | Ajouter une source oblige à modifier 4 fichiers. Aucun test ne peut isoler une étape. | Pipeline en étapes pures : `fetch → normalize(Observation) → resolve(entités) → features(par CVE, datées) → rules(version) → decision`. Les métadonnées de source (rôle primaire/relais, fiabilité, capacités) passent dans `sources.yaml`. | L |
| 4.2 | Aucun **profil de parc**. La watchlist est une sous-chaîne (`pat in haystack`, [L688-689](../app/services/collector_service.py#L688-L689)) : « ssh » matche « openssh » et n'importe quel résumé qui le cite. Elle ajoute +10 fixes **après** normalisation. | Pertinence non modélisée, faux positifs de watchlist. | Table `assets` (vendor, product, version, exposition internet oui/non, criticité). Correspondance par CPE/PURL **et plage de versions** (données OSV/NVD). La pertinence devient une **dimension** (Concerné / Peut-être / Non concerné), pas un bonus. | M→L |
| 4.3 | Aucun snooze ou mute. | Fatigue. | `snooze(signal, conditions)` avec réveil sur **changement significatif** : nouveau PoC crédible, EPSS +X pts ou franchissement d'un percentile, entrée KEV, nouvelle source primaire, correspondance avec un asset. | M |
| 4.4 | Pages statiques régénérées depuis une base SQLite stockée dans `actions/cache` ([workflow](../.github/workflows/vigisignal-pages.yml)). | Le cache GitHub est évincé après 7 jours sans accès ou en cas de pression de stockage. Perte de l'historique, des snapshots et de la déduplication des alertes : **tempête d'alertes** au run suivant. | Persister la base dans un stockage durable (branche `data`, release asset, bucket) ou servir l'application. | S |

### Axe 5 — Fiabilité, sécurité & boucle de feedback

| # | Constat | Risque | Recommandation | Effort |
|---|---|---|---|---|
| 5.1 | **Aucune vérité terrain** : pas de table de décisions analyste. Les « délais d'avance » ([analytics_service.py L383-413](../app/services/analytics_service.py#L383-L413)) comparent les dates de publication **déclarées** par les sources et **filtrent les valeurs négatives** (`0 ≤ diff`). | La métrique est biaisée par construction (toujours positive). Elle ne mesure pas l'outil. | Mesurer **l'outil** : pour chaque CVE entrée dans KEV, `lead = kev.date_added − première fois où VigiSignal l'a classée ≥ Émergent`. Suivre aussi **précision@k** (part des Imminent entrés dans KEV ou exploités sous 30/90 j), **rappel** (part des entrées KEV qu'on avait vues venir) et le **taux de bruit** déclaré par l'analyste. | M |
| 5.2 | HTTP 429 : `Retry-After` plafonné à 10 s, format date HTTP ignoré ([http_client.py L207-213](../app/collectors/http_client.py#L207-L213)). Les enrichissements contournent le disjoncteur (`respect_circuit_breaker=False`) et **avalent les exceptions** (`except: pass`, [enrichment.py L228-229](../app/collectors/enrichment.py#L224-L229)). Statut OSV toujours « ok ». | Bannissement par l'API. Pannes silencieuses : « 0 résultat » est indiscernable de « cassé ». | Respecter `Retry-After` (reporter au run suivant plutôt que dormir). Budget de requêtes par domaine. Compter les erreurs de parsing par source. | S |
| 5.3 | **Changement de format silencieux** : si un flux change de structure, le parseur renvoie `[]` et la source est marquée `ok`. | Une source morte paraît saine. | Garde-fous : nombre d'items < 20 % de la moyenne sur 7 jours = `degraded`. Validation de schéma minimale par parseur. | S |
| 5.4 | **Écrasement d'état** : `upsert_raw_items` écrase titre, résumé et JSON brut ([repositories.py L413-465](../app/storage/repositories.py#L413-L465)). `http_cache` garde un seul payload. `source_sightings_timeline` ne garde que la 1re observation. Les snapshots ne stockent ni le détail du score, ni les entrées, ni la version des règles. | Impossible de savoir pourquoi un score a changé hier. Un éditeur qui modifie discrètement son avis (ajout de « exploited ») est **invisible**, alors que c'est un signal faible majeur. | Observations **append-only** avec `content_hash`. Une modification crée une nouvelle version, et le **diff devient un signal** (« avis Fortinet modifié : ajout de “exploited in the wild” »). | M |
| 5.5 | **Faux PoC** : Exploit-DB, commits Nuclei (un commit qui *retire* un template compte aussi) et PoC-in-GitHub sont pris pour argent comptant. Aucun filtrage des dépôts générés par IA, pièges à malware ou recyclés. | **Empoisonnement** : n'importe qui peut créer un dépôt GitHub « CVE-XXXX PoC » et faire monter une CVE. | Niveaux de crédibilité : `vérifié` (Metasploit, Nuclei fusionné dans un template, ExploitDB vérifié), `indice` (dépôt GitHub). Heuristiques pour les dépôts : âge du compte, étoiles venant de comptes non suspects, présence de code vs README seul, binaires. Un PoC « indice » ne peut **pas** à lui seul faire franchir un niveau. | M |
| 5.6 | SSRF via `POST /api/sources` + redirections, et vérification CERT-FR par sous-chaîne (`"cert.ssi.gouv.fr" in item.url`, [L204-206](../app/services/collector_service.py#L204-L206)) contournable (`https://evil.tld/?cert.ssi.gouv.fr`). | Accès au réseau interne. | Liste blanche d'hôtes par source (comparaison exacte du host parsé). Refus des IP privées, link-local et loopback après résolution DNS. Redirections limitées au même hôte. | S |
| 5.7 | XSS snippet et `</script>` (#5). | Exécution de JS via des flux externes. | Échapper côté serveur puis ne réinsérer que `<mark>`. JSON embarqué avec `<` → `\u003c`. **CSP** stricte (`script-src 'self'`, sans `onclick` inline). | S |
| 5.8 | API sans authentification, CORS par défaut, mutations en GET/POST libres. | Tout le monde sur le réseau peut modifier les sources et la watchlist. | Bind `127.0.0.1` par défaut, jeton d'API (ou proxy SSO), mutations en POST avec jeton CSRF. | S |
| 5.9 | Secrets : les webhooks sont passés en argument CLI (`--slack`), donc visibles dans `ps` et l'historique shell. | Fuite. | Variables d'environnement uniquement. | S |
| 5.10 | Pas de LLM aujourd'hui. **Si vous en ajoutez un** pour résumer des README, issues ou posts : textes non fiables = **prompt injection**. | Un README piégé peut faire écrire « faux positif, ignorer » au LLM. | Le LLM n'émet jamais de décision ni de score : seulement un résumé, toujours étiqueté, avec sortie structurée validée et sans outils. Le texte source reste visible à côté. | — |
| 5.11 | Alertes : le hash de contenu inclut `score // 5` ([dispatcher.py L15-25](../app/alerting/dispatcher.py#L15-L25)). Un score qui oscille entre 59 et 60 renvoie l'alerte. Le délai de 24 h fait aussi renvoyer chaque jour une alerte **inchangée**. Les zombies sont alertés. | Spam de webhook. | N'alerter que sur une **transition d'état** (nouveau niveau, nouvelle preuve), jamais sur le simple passage du temps. | S |
| 5.12 | **Reproductibilité** : ni version des règles, ni snapshot des entrées, ni horloge figée. | Impossible de rejouer ou d'expliquer un score passé. | `rules_version` (hash du module de règles + config), `run_manifest` (hash de chaque payload source), mode `replay --run-id`. | M |

---

## 3. Refonte UX & architecture de l'information

### Principe : 3 files, pas 1 classement
| File | Contenu | Action attendue |
|---|---|---|
| 🔴 **Exploitée & me concerne** | KEV / exploitation confirmée **et** asset correspondant | Patch ou mitigation maintenant |
| 🟠 **Signal précoce** | Pas encore confirmée, mais preuve forte **récente** (Δ EPSS, PoC crédible, ZDI, avis éditeur modifié) | Vérifier l'exposition, préparer |
| ⚪ **Contexte** (replié) | Reste : bruit filtré, compteur visible | Rien (consultable) |

### Écran 1 — « À trier » (écran d'accueil)
```
┌─────────────────────────────────────────────────────────────────────────────┐
│ VigiSignal   Dernier run : il y a 2 h ✓   ⚠ NVD en retard (31 h) → statut   │
│                                           d'analyse NVD non fiable          │
├──────────────┬──────────────────────────────────────────────────────────────┤
│ FILES        │ Depuis votre dernière visite : 4 nouveaux · 2 changements    │
│ 🔴 Exploitée 2│                                                              │
│ 🟠 Précoce   6│ ▼ Fortinet FortiOS (2)                                       │
│ ⚪ Contexte 311│ ┌──────────────────────────────────────────────────────────┐│
│              │ │ 🔴 CVE-2026-1234 · FortiOS SSL-VPN · exécution de code    ││
│ FILTRES      │ │    à distance sans authentification                       ││
│ ☑ Mon parc   │ │ POURQUOI MAINTENANT  [ENTRÉE KEV hier] [EPSS 4%→61%]      ││
│ ☐ Tout       │ │ CONFIANCE  ●●● Haute — 3 sources primaires (CISA, Fortinet││
│ Produit ▾    │ │            PSIRT, CIRCL sighting)                         ││
│ Statut ▾     │ │ VOUS       FortiGate 7.2.4 exposé internet (2 équipements)││
│ Source ▾     │ │ [Pertinent] [Pas concerné] [Snooze…] [Détail →]           ││
│              │ └──────────────────────────────────────────────────────────┘│
│ Tri : Changé │ ▶ Google Chrome (5) — 1 PoC, aucun KEV                       │
│  ↓ puis prio │ ▶ Linux kernel (14) — aucun signal d'exploitation  (replié) │
└──────────────┴──────────────────────────────────────────────────────────────┘
```

### Écran 2 — Détail (panneau latéral, 3 niveaux progressifs)
```
CVE-2026-1234 — FortiOS SSL-VPN            [Pertinent][Bruit][Snooze][Assigner]
─ RÉSUMÉ ────────────────────────────────────────────────────────────────────
 Exploitation : ●●● Confirmée (CISA KEV 2026-12-31)
 Impact       : ●●● Critique (RCE, réseau, sans authentification — CVSS 9.8)
 Pertinence   : ●●● Concerné — FortiGate 7.2.4 ∈ plage vulnérable < 7.2.7
 Correctif    : ✓ Disponible (7.2.7, publié 2026-12-20)
 Prochaine action suggérée : appliquer 7.2.7 ou désactiver SSL-VPN
─ CE QUI A CHANGÉ (fenêtre 7 j) ─────────────────────────────────────────────
 12-20  Avis Fortinet publié (FG-IR-26-xxx)            ↗
 12-27  EPSS 4 % → 18 %
 12-29  Nuclei template fusionné                        ↗
 12-30  Avis Fortinet MODIFIÉ : + "exploited in the wild"   (diff)
 12-31  Entrée CISA KEV                                 ↗
 Délai gagné par VigiSignal : Précoce dès le 12-29 → 2 j avant KEV
─ PREUVES (une ligne par observation) ───────────────────────────────────────
 Source        Rôle       Date   Extrait                              Lien
 fortinet      primaire   12-20  "A heap overflow in SSL-VPN…"        ↗
 cisa_kev      référence  12-31  "Fortinet FortiOS Heap Overflow"     ↗
 ⚠ Contradiction : NVD CVSS 8.1 vs éditeur 9.8
─ DONNÉES BRUTES ▸ (replié : JSON des observations, règles v2027.01.1) ──────
```

### Écran 3 — Santé & mesure
- Tableau des sources : fraîcheur, items vs moyenne sur 7 j, erreurs, `Retry-After`, **impact** (« KEV périmé → 312 statuts en “inconnu” »).
- Mesure de l'outil : précision@20, délai médian gagné avant KEV, taux de « Bruit » déclaré, pour chaque version de règles.

### États vides & dégradés
| Situation | Affichage |
|---|---|
| Premier run | « Aucun historique : les “changements” apparaîtront au 2e run. » Pas de delta trompeur. |
| Source de référence périmée (> 24 h) | Bandeau orange. Champs liés affichés « ? inconnu » (jamais « non »). |
| 429 / quota | « EPSS reporté (quota) — valeurs d'hier, datées. » |
| CVE non enrichie | « EPSS : non récupéré », distinct de « EPSS : 0,1 % ». |
| File vide | « Rien de nouveau depuis votre dernière visite ✓ », avec un lien vers Contexte. |
| Volume élevé | Groupement par produit replié + pagination + compteur « 311 masqués (bruit) ». |

### Schéma de données UI minimal (par signal)
```json
{
  "cve_id": "CVE-2026-1234",
  "title_plain": "FortiOS SSL-VPN — exécution de code à distance sans authentification",
  "product": {"vendor": "Fortinet", "name": "FortiOS", "cpe": "cpe:2.3:o:fortinet:fortios:*"},
  "lane": "exploited_relevant | early_signal | context",
  "dimensions": {
    "exploitation": {"level": "confirmed|likely|poc|none|unknown", "evidence_ids": ["obs_12"]},
    "impact":       {"level": "critical|high|medium|low|unknown", "why": "RCE, AV:N/PR:N"},
    "relevance":    {"level": "affected|maybe|not_affected|no_inventory", "assets": ["fw-paris-01"]}
  },
  "confidence": {"level": "high|medium|low", "primary_sources": 3, "contradictions": ["cvss"]},
  "status_refs": {
    "kev":   {"state": "yes|no|unknown", "date": "2026-12-31"},
    "epss":  {"value": 0.61, "percentile": 0.98, "delta_7d": 0.57, "as_of": "2026-12-31", "state": "ok|stale|not_fetched"},
    "patch": {"state": "available|none|unknown", "version": "7.2.7"}
  },
  "changes_since_last_run": [{"type": "kev_added", "at": "..."}, {"type": "epss_jump", "from": 0.04, "to": 0.61}],
  "observation_window": {"from": "2026-12-20", "to": "2026-12-31"},
  "suggested_action": "patch|mitigate|verify_exposure|watch|none",
  "triage": {"state": "new|relevant|noise|not_affected|snoozed", "snooze_until_change": ["new_poc", "epss_delta>0.1", "kev"], "by": "...", "note": "..."},
  "provenance": {"rules_version": "2027.01.1", "run_id": "run-…", "computed_at": "..."}
}
```

---

## 4. Plan de migration incrémental

```mermaid
flowchart LR
  E1["Étape 1 : sécurité et correctifs de vérité"] --> E2["Étape 2 : scoring, historique, anti-bruit"]
  E2 --> E3["Étape 3 : vérité terrain et observabilité"]
  E3 --> E4["Étape 4 : refonte de l'interface"]
```

**Étape 1 — Quick wins & sécurisation (≈ 1–2 j, tout en S)**
1. XSS : échapper le snippet, JSON embarqué avec `\u003c`, CSP.
2. API : bind local, jeton, liste blanche d'hôtes et anti-SSRF, suppression de la modification d'URL de source via l'API (ou admin uniquement).
3. KEV complet dans une table dédiée (corrige #1).
4. Exploitation active uniquement depuis des champs structurés (corrige #2).
5. Purge ou marquage `stale` des signaux non recalculés (zombies).
6. Retirer la watchlist de l'export public. Persistance durable de la base dans le workflow.
7. Alertes : uniquement sur transition d'état.

**Étape 2 — Scoring, historique & anti-bruit (≈ 1 semaine, M/L)**
1. Observations append-only + versions d'avis (diff = signal).
2. Historique EPSS local (CSV quotidien complet) → deltas par date, toutes les CVE.
3. Suppression des bonus « absent de » (#3). Sources primaires vs relais.
4. Modèle 3 dimensions + arbre de décision versionné (`rules_version`).
5. Crédibilité des PoC (vérifié vs indice).
6. Inventaire `assets` minimal (CSV) + correspondance CPE/PURL/version.

**Étape 3 — Vérité terrain & observabilité (≈ 3–4 j, M)**
1. Table `triage_decisions` (pertinent, bruit, pas concerné, snooze avec conditions de réveil).
2. Métriques rétrospectives par version de règles : délai gagné avant KEV, précision@k, rappel KEV, taux de bruit.
3. `run_manifest` (hash des payloads) + commande `replay`.
4. Santé des sources : détection des effondrements de volume et des erreurs de parsing.

**Étape 4 — Refonte UI (≈ 1 semaine, M/L)**
1. Écran « À trier » (3 files, groupement produit, puces de changement).
2. Panneau Détail progressif (résumé → changements → preuves → brut).
3. Actions de triage + raccourcis clavier + URL partageable.
4. Écran Santé & mesure. Graphiques actuels déplacés dans « Tendances ».

> [!IMPORTANT]
> L'ordre compte. Refaire l'UI avant l'étape 2 reviendrait à habiller un score qui ne distingue pas le signal du bruit. L'étape 1 est un prérequis de sécurité, quelle que soit la suite.

---

## 5. Questions ouvertes / hypothèses à valider

1. **Objectif principal** : protéger **votre** parc (gestion des vulnérabilités : « dois-je patcher ? ») ou faire une **veille globale** (CTI : « qu'est-ce qui monte dans le monde ? ») ?
   - **Réponse :** *veille globale* → la file par défaut devient **Signal précoce** (ce qui monte dans le monde), suivie de **Confirmé exploité (KEV)**, sans filtre de parc imposé.
2. **Inventaire** : avez-vous une liste de vos technologies et versions (même un CSV ou un export SBOM) ?
   - **Réponse :** *non* → on abandonne la dimension « Pertinence / assets » (et les versions CPE/PURL) pour rester sur **2 dimensions principales** (Exploitation + Impact) + une **Watchlist** optionnelle de thèmes/produits d'intérêt.
3. **Utilisateurs** : vous seule, ou une équipe (multi-utilisateurs, assignation, authentification) ?
   - **Réponse :** *un seul* → pas besoin de gestion d'équipe ni d'assignation.
4. **Déploiement** : GitHub Pages statique (lecture seule, **sans triage possible** car il faut écrire quelque part) ou serveur FastAPI hébergé ? Le dépôt et le site sont-ils publics ?
   - **Réponse :** *GitHub Pages* → site statique en lecture seule ; le triage persistant (snooze, « pertinent / bruit ») pourra reposer soit sur le `localStorage` du navigateur (mono-poste), soit sur un fichier versionné / GitHub Issues si besoin de synchronisation. Attention à ne **rien exposer de privé** dans le bundle JSON publié.
5. **Volume acceptable** : combien d'éléments par jour êtes-vous prête à regarder (5 ? 20 ?) ? Cela calibre les seuils de la file « Signal précoce ».
   - **Réponse :** *(à préciser — défaut proposé : 5 à 10 signaux/jour)*
6. **Alertes** : quels canaux réellement utilisés, et sur quels événements (entrée KEV, nouveaux signaux précoces ?) ?
   - **Réponse :** *(à préciser)*
7. **LLM** : envisagez-vous des résumés par IA ? Si oui, on prévoit dès maintenant l'isolement anti-injection.
   - **Réponse :** *oui, mais gratuit* → envisageable dans GitHub Actions via un tier gratuit (ex. Gemini API free tier, Groq, ou GitHub Models avec `GITHUB_TOKEN`) uniquement pour générer un **résumé vulgarisé en français** sur les top signaux, strictement isolé du scoring (sortie structurée validée, texte source conservé à côté, jamais de décision prise par le LLM).
8. **Compatibilité** : peut-on casser l'API v1 et le format d'export actuels, ou faut-il les maintenir ?
   - **Réponse :** *oui, on peut casser* → permet de repartir sur un schéma de données propre (observations append-only, modèle à 2 dimensions, nouveau JSON pour le site statique).
9. **Stack** : garder Python/FastAPI/SQLite et un front en HTML/JS sans framework ?
   - **Réponse :** *oui* → on conserve la stack actuelle, légère et parfaitement adaptée au pipeline GitHub Actions + export statique GitHub Pages.
