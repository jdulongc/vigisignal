"""Génération de la note de synthèse VigiSignal v3 en Markdown (français, 3 files, 2 dimensions)."""

from __future__ import annotations

import re
from typing import Any

_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,})\b", re.IGNORECASE)

_EXPL_FR = {
    "confirmed": "Confirmée",
    "likely": "Probable",
    "poc": "PoC / précoce",
    "none": "Aucune preuve",
    "unknown": "Inconnue",
}
_IMP_FR = {
    "critical": "Critique",
    "high": "Élevé",
    "medium": "Moyen",
    "low": "Faible",
    "unknown": "Inconnu",
}


def _cve_nvd_url(cve: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve.upper()}"


def _cve_org_url(cve: str) -> str:
    return f"https://www.cve.org/CVERecord?id={cve.upper()}"


def _linkify_cves_md(text: str) -> str:
    if not text:
        return text
    return _CVE_RE.sub(lambda m: f"[{m.group(1).upper()}]({_cve_nvd_url(m.group(1))})", text)


def _fmt_epss(s: dict[str, Any]) -> str:
    ep = (s.get("status_refs") or {}).get("epss") or {}
    val = ep.get("value")
    if val is None:
        return "non récupéré"
    d7 = ep.get("delta_7d")
    d_str = f" (Δ7j {d7 * 100:+.1f} pts)" if d7 is not None else ""
    as_of = f" au {ep['as_of']}" if ep.get("as_of") else ""
    return f"{val * 100:.1f} %{d_str}{as_of}"


def _signal_block(s: dict[str, Any]) -> str:
    key = str(s["signal_key"])
    cve = s.get("cve_id") or (key if _CVE_RE.fullmatch(key) else None)
    key_md = f"[**`{key}`**]({_cve_nvd_url(key)})" if _CVE_RE.fullmatch(key) else f"**`{key}`**"
    title = _linkify_cves_md((s.get("title_plain") or s.get("title") or key)[:130])
    prod = s.get("product") or {}
    expl = s.get("exploitation") or {}
    imp = s.get("impact") or {}
    conf = s.get("confidence") or {}
    kev_state = ((s.get("status_refs") or {}).get("kev") or {}).get("state", "unknown")
    kev_fr = {"yes": "OUI", "no": "non", "unknown": "? inconnu"}.get(kev_state, "? inconnu")
    changes = [c.get("label") for c in (s.get("changes_since_last_run") or []) if c.get("label")]
    ch_txt = f" | Changements : {', '.join(changes)}" if changes else ""
    cert_url = str(((s.get("status_refs") or {}).get("certfr") or {}).get("url") or "").strip()
    link_parts: list[str] = []
    if cve:
        link_parts.append(f"[NVD]({_cve_nvd_url(cve)})")
        link_parts.append(f"[CVE.org]({_cve_org_url(cve)})")
    if cert_url.startswith("https://"):
        link_parts.append(f"[CERT-FR]({cert_url})")
    links_txt = f" | Liens : {' · '.join(link_parts)}" if link_parts else ""
    extra_lines: list[str] = []
    ai_diffs = [d for d in (s.get("ai_diffs") or []) if d.get("category") != "editorial_only"]
    if ai_diffs:
        d0 = ai_diffs[0]
        extra_lines.append(
            f"  - Diff IA (**{d0.get('label_fr') or d0.get('category')}**) : {_linkify_cves_md(d0.get('reason_fr') or '')}"
        )
    ai_sum = s.get("ai_summary") or {}
    ops_parts: list[str] = []
    if ai_sum.get("exposure_check_fr"):
        ops_parts.append(f"Exposition : {_linkify_cves_md(ai_sum['exposure_check_fr'])}")
    if ai_sum.get("mitigation_fr"):
        ops_parts.append(f"Mitigation : {_linkify_cves_md(ai_sum['mitigation_fr'])}")
    if ops_parts:
        extra_lines.append(f"  - Repères IA (à vérifier) : {' | '.join(ops_parts)}")
    extra_txt = ("\n" + "\n".join(extra_lines)) if extra_lines else ""
    return (
        f"- {key_md} — {title}\n"
        f"  - Produit : **{prod.get('vendor') or 'Inconnu'} / {prod.get('name') or 'Non identifié'}**"
        f" | Exploitation : **{_EXPL_FR.get(expl.get('level'), expl.get('level'))}** ({expl.get('why') or '—'})\n"
        f"  - Impact : **{_IMP_FR.get(imp.get('level'), imp.get('level'))}** ({imp.get('why') or '—'})"
        f" | Confiance : `{conf.get('level')}` ({conf.get('primary_sources', 0)} source(s) primaire(s))\n"
        f"  - KEV : `{kev_fr}` | EPSS : `{_fmt_epss(s)}`{ch_txt}{links_txt}{extra_txt}"
    )


def render_brief_markdown(signals: list[dict[str, Any]], health: dict[str, Any]) -> str:
    early = [s for s in signals if s.get("lane") == "early_signal"]
    confirmed = [s for s in signals if s.get("lane") == "confirmed_exploited"]
    context_cnt = sum(1 for s in signals if s.get("lane") == "context")
    ss = health.get("sources_summary") or {}
    last_run = health.get("last_run") or {}

    lines = [
        "# VigiSignal v3 — Synthèse de veille globale des signaux faibles",
        "",
        f"**Générée le** : `{health.get('generated_at', '')}`  ",
        f"**Règles** : `{health.get('rules_version', '')}` | **Run** : `{last_run.get('run_id', '—')}`  ",
        f"**Catalogue CISA KEV complet** : `{health.get('kev_catalog_size', 0)}` CVE | **EPSS** : `{health.get('latest_epss_date') or 'non récupéré'}`  ",
        f"**Sources** : `{ss.get('ok', 0)}/{ss.get('enabled', 0)}` OK (dégradées : {ss.get('degraded', 0)}, 429 : {ss.get('rate_limited', 0)}, erreurs : {ss.get('error', 0)})",
        "",
    ]

    exec_sum = health.get("exec_summary")
    if exec_sum and exec_sum.get("headline_fr"):
        lines.extend([
            "## Briefing IA de la mise à jour",
            "",
            f"*{exec_sum.get('label', 'Synthèse IA (à vérifier avec les preuves)')} — `{exec_sum.get('model', '')}` · `{exec_sum.get('generated_at', '')}`*",
            "",
            f"**{_linkify_cves_md(exec_sum['headline_fr'])}**",
            "",
            _linkify_cves_md(exec_sum.get("overview_fr") or ""),
            "",
        ])
        news = exec_sum.get("whats_new_fr") or []
        if news:
            for item in news:
                lines.append(f"- {_linkify_cves_md(str(item))}")
            lines.append("")
        if exec_sum.get("watch_focus_fr"):
            lines.append(f"**À surveiller (24–72 h)** : {_linkify_cves_md(exec_sum['watch_focus_fr'])}")
            lines.append("")

    camp_obj = health.get("campaigns") or {}
    camp_list = camp_obj.get("campaigns") if isinstance(camp_obj, dict) else []
    if camp_list:
        lines.extend(["## Campagnes thématiques corrélées (IA)", ""])
        for c in camp_list:
            cids = ", ".join(_linkify_cves_md(x) for x in (c.get("cve_ids") or []))
            lines.append(f"- **{c.get('title_fr', '')}** ({c.get('theme_fr', '')}) — {c.get('summary_fr', '')} [{cids}]")
        lines.append("")

    weekly = health.get("weekly_rssi") or {}
    if isinstance(weekly, dict) and weekly.get("headline_fr"):
        lines.extend([
            f"## Note hebdomadaire RSSI / COMEX ({weekly.get('iso_week', '')})",
            "",
            f"*Posture : `{weekly.get('posture_level', '')}` · `{weekly.get('model', '')}`*",
            "",
            f"**{_linkify_cves_md(weekly['headline_fr'])}**",
            "",
            _linkify_cves_md(weekly.get("executive_summary_fr") or ""),
            "",
        ])
        for r in (weekly.get("top_risks_fr") or [])[:5]:
            lines.append(f"- {_linkify_cves_md(str(r))}")
        lines.append("")

    if health.get("banners"):
        lines.append("## ⚠ Alertes de fraîcheur / qualité des données")
        lines.append("")
        for b in health["banners"]:
            lines.append(f"- {b['message']}")
        lines.append("")

    lines.extend([
        "## Répartition des 3 files",
        "",
        f"- **🟠 Signal précoce** (à vérifier avant KEV) : **{len(early)}**",
        f"- **🔴 Confirmé exploité** (KEV / exploitation structurée) : **{len(confirmed)}**",
        f"- **⚪ Contexte** (bruit filtré) : **{context_cnt}**",
        "",
        "## 1. Signal précoce (file par défaut)",
        "",
    ])
    if early:
        lines.extend(_signal_block(s) for s in early[:25])
    else:
        lines.append("*Aucun signal précoce actif sur cette collecte.*")

    lines.extend(["", "## 2. Confirmé exploité (KEV & sources structurées)", ""])
    if confirmed:
        lines.extend(_signal_block(s) for s in confirmed[:25])
    else:
        lines.append("*Aucune exploitation confirmée dans la fenêtre active.*")

    lines.extend([
        "",
        "---",
        "*VigiSignal v3 — modèle explicite à 2 dimensions (Exploitation + Impact), 3 files, sources primaires vs relais, sans bonus d'absence.*",
        "",
    ])
    return "\n".join(lines)
