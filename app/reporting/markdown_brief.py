"""Génération de la note de synthèse exécutive en Markdown (français)."""

from __future__ import annotations

import re
from typing import Any

_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,})\b", re.IGNORECASE)


def _cve_nvd_url(cve: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve.upper()}"


def _cve_org_url(cve: str) -> str:
    return f"https://www.cve.org/CVERecord?id={cve.upper()}"


def _linkify_cves_md(text: str) -> str:
    if not text:
        return text
    return _CVE_RE.sub(lambda m: f"[{m.group(1).upper()}]({_cve_nvd_url(m.group(1))})", text)


def _fmt_epss(sig: dict[str, Any]) -> str:
    e = sig.get("epss_score")
    d7 = sig.get("epss_delta_7d")
    if e is None:
        return "n/a"
    d_str = f" (Δ7j {d7*100:+.1f} pts)" if d7 is not None else ""
    return f"{e*100:.1f}%{d_str}"


def _signal_key_md(s: dict[str, Any]) -> tuple[str, str | None]:
    key = str(s["signal_key"])
    cve_raw = s.get("cve_id")
    cve = cve_raw.upper() if cve_raw and _CVE_RE.fullmatch(str(cve_raw)) else None
    if _CVE_RE.fullmatch(key):
        cve = key.upper()
        return f"[**`{key.upper()}`**]({_cve_nvd_url(key)})", cve
    if cve:
        return f"**`{key}`** ([`{cve}`]({_cve_nvd_url(cve)}))", cve
    return f"**`{key}`**", None


def _signal_line(s: dict[str, Any]) -> str:
    root = f"{s.get('root_vendor') or '—'} / {s.get('root_product') or '—'}"
    down = ", ".join(s.get("downstream_vendors") or [])
    down_txt = f" | Aval : {down}" if down else ""
    flags: list[str] = []
    if s.get("is_pre_kev"):
        flags.append("Pré-KEV")
    if s.get("is_pre_certfr"):
        flags.append("Pré-CERT-FR")
    if s.get("is_pre_cve"):
        flags.append("Pré-CVE")
    if s.get("has_nuclei"):
        flags.append("Nuclei")
    if s.get("reactivated_legacy"):
        flags.append("Ancienne CVE réactivée")
    reasons = _linkify_cves_md("; ".join(((s.get("score_breakdown") or {}).get("reasons") or [])[:3]))
    key_md, cve = _signal_key_md(s)
    links_txt = f" | Liens : [NVD]({_cve_nvd_url(cve)}) · [CVE.org]({_cve_org_url(cve)})" if cve else ""
    return (
        f"- {key_md} — **{s['score']}/100 ({s['level']})** · "
        f"{_linkify_cves_md(s['title'][:110])}\n"
        f"  - Composant racine : *{root}*{down_txt}\n"
        f"  - CVSS : `{s.get('cvss_score') or 'n/a'}` | EPSS : `{_fmt_epss(s)}` | "
        f"Sources : `{s.get('source_count', 0)}` | Statuts : {', '.join(flags) or 'Standard'}{links_txt}\n"
        f"  - Justification : {reasons or '—'}"
    )


def render_brief_markdown(brief: dict[str, Any]) -> str:
    ov = brief["overview"]
    ds = brief.get("delta_summary") or {}
    lts = brief.get("lead_times_summary") or {}

    pa = brief.get("posture_analysis") or {}

    lines: list[str] = [
        "# VigiSignal v2 — Note de synthèse exécutive des menaces",
        "",
        f"**Générée le** : `{brief['generated_at']}`  ",
        f"**Posture globale** : **{brief['posture']}** — Indice de tension **{pa.get('tension_index', 'n/a')}/100** (tendance : **{pa.get('trend', 'Stable')}**)  ",
        f"{brief['posture_detail']}",
        "",
    ]
    if pa.get("executive_narrative"):
        lines.extend([f"> {_linkify_cves_md(pa['executive_narrative'])}", ""])

    if pa.get("risk_drivers"):
        lines.extend(["## 1. Diagnostic de posture des menaces", ""])
        for drv in pa["risk_drivers"]:
            metrics_txt = " · ".join(
                f"**{m['label']}** : {_linkify_cves_md(str(m['value']))}" for m in drv.get("metrics") or []
            )
            lines.append(f"- **{drv['title']}** — *{drv['headline']}*  \n  {metrics_txt}")
        lines.append("")

    if pa.get("recommendations"):
        lines.extend(["### Plan d'action SOC recommandé", ""])
        for rec in pa["recommendations"]:
            lines.append(f"- **[{rec['priority']}]** {_linkify_cves_md(rec['action'])}")
        lines.append("")

    lines.extend([
        "## 2. Indicateurs clés",
        "",
        "| Indicateur | Valeur |",
        "|---|---|",
        f"| Signaux suivis | **{ov['total_signals']}** (score moyen : {ov['avg_score']}/100) |",
        f"| Imminents (≥ 58) | **{ov['levels'].get('Imminent', 0)}** |",
        f"| Émergents (40–57) | **{ov['levels'].get('Émergent', 0)}** |",
        f"| Surveillance (22–39) | **{ov['levels'].get('Surveillance', 0)}** |",
        f"| Pré-KEV prioritaires | **{ov['pre_kev_priority']}** |",
        f"| Pré-CERT-FR prioritaires | **{ov['pre_certfr_priority']}** |",
        f"| Avis pré-CVE | **{ov['pre_cve_count']}** |",
        f"| Anciennes CVE réactivées / atténuées | **{ov['reactivated_legacy']}** / {ov['age_decayed_count']} |",
        f"| Santé des sources | **{ov['sources_ok']}/{ov['sources_enabled']}** OK ({ov['sources_cached_304']} en cache 304/TTL) |",
        f"| Nouveautés / promotions (delta) | **+{ds.get('new_count', 0)}** / **{ds.get('promoted_count', 0)}** |",
        f"| Avance médiane avant CERT-FR | **{lts.get('median_lead_before_certfr_hours') or 'n/a'} h** |",
        f"| Avance médiane avant CISA KEV | **{lts.get('median_lead_before_kev_hours') or 'n/a'} h** |",
        "",
        "## 3. Urgences 24 h (Signaux imminents)",
        "",
    ])
    if brief["urgences_24h"]:
        lines.extend(_signal_line(s) for s in brief["urgences_24h"][:10])
    else:
        lines.append("*Aucun signal imminent sur cette collecte.*")

    if brief.get("recent_24h"):
        lines.extend(["", "## 3bis. Dernières détections (24 h / 72 h)", ""])
        lines.extend(_signal_line(s) for s in brief["recent_24h"][:8])

    lines.extend(["", "## 3. Anticipation pré-KEV 72 h", ""])
    if brief["anticipation_pre_kev_72h"]:
        lines.extend(_signal_line(s) for s in brief["anticipation_pre_kev_72h"][:10])
    else:
        lines.append("*Aucun signal pré-KEV émergent supplémentaire.*")

    if brief.get("pre_cve_watch"):
        lines.extend(["", "## 4. Signaux pré-CVE / pré-correctif", ""])
        lines.extend(_signal_line(s) for s in brief["pre_cve_watch"][:6])

    lines.extend(["", "## 5. Veille 7 jours (Surveillance)", ""])
    if brief["veille_7j"]:
        for s in brief["veille_7j"][:8]:
            key_md, _ = _signal_key_md(s)
            lines.append(
                f"- {key_md} ({s['score']}/100) — **{s.get('root_product') or s.get('root_vendor')}** : {_linkify_cves_md(s['title'][:95])}"
            )
    else:
        lines.append("*Aucun signal en surveillance.*")

    lines.extend(["", "## 6. Clusters — Composants racines vs Éditeurs aval", ""])
    lines.append("### Top composants racines (7 j / 30 j)")
    if brief.get("top_root_clusters"):
        lines.append("")
        lines.append("| Composant racine | 7 j | 30 j | Imminents | Score max | Vélocité |")
        lines.append("|---|---|---|---|---|---|")
        for c in brief["top_root_clusters"][:8]:
            lines.append(
                f"| {c['name']} | {c['signal_count_7d']} | {c['signal_count_30d']} | "
                f"{c['imminent_count']} | {c['max_score']} | {c['velocity_ratio']:.2f} |"
            )
    else:
        lines.append("*Pas encore assez de volume pour former des clusters.*")

    lines.append("")
    lines.append("### Top éditeurs impactés en aval")
    if brief.get("top_downstream_clusters"):
        lines.append("")
        lines.append("| Éditeur aval | 7 j | 30 j | Imminents | Score max | Vélocité |")
        lines.append("|---|---|---|---|---|---|")
        for c in brief["top_downstream_clusters"][:8]:
            lines.append(
                f"| {c['name']} | {c['signal_count_7d']} | {c['signal_count_30d']} | "
                f"{c['imminent_count']} | {c['max_score']} | {c['velocity_ratio']:.2f} |"
            )
    else:
        lines.append("*Aucun cluster aval notable.*")

    lines.extend(
        [
            "",
            "---",
            "*Note générée automatiquement par VigiSignal v2 (analyse explicable, anti-bruit vieilles CVE, séparation composant racine / aval).*",
            "",
        ]
    )
    return "\n".join(lines)
