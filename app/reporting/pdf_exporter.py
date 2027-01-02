"""Export PDF VigiSignal v3 via Google Chrome headless."""

from __future__ import annotations

import html
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,})\b", re.IGNORECASE)

_EXPL_FR = {"confirmed": "Confirmée", "likely": "Probable", "poc": "PoC", "none": "Aucune", "unknown": "Inconnue"}
_IMP_FR = {"critical": "Critique", "high": "Élevé", "medium": "Moyen", "low": "Faible", "unknown": "Inconnu"}


def _linkify_cves_html(text: str) -> str:
    escaped = html.escape(str(text or ""))
    return _CVE_RE.sub(
        lambda m: (
            f'<a class="cve-link" href="https://nvd.nist.gov/vuln/detail/{m.group(1).upper()}">'
            f"{m.group(1).upper()}</a>"
        ),
        escaped,
    )


def _build_printable_html(signals: list[dict[str, Any]], health: dict[str, Any]) -> str:
    early = [s for s in signals if s.get("lane") == "early_signal"]
    confirmed = [s for s in signals if s.get("lane") == "confirmed_exploited"]
    context_cnt = sum(1 for s in signals if s.get("lane") == "context")
    ss = health.get("sources_summary") or {}

    def _rows(sigs: list[dict[str, Any]], max_n: int = 20) -> str:
        if not sigs:
            return '<tr><td colspan="5" class="muted">Aucun signal dans cette file.</td></tr>'
        parts: list[str] = []
        for s in sigs[:max_n]:
            prod = s.get("product") or {}
            expl = s.get("exploitation") or {}
            imp = s.get("impact") or {}
            refs = s.get("status_refs") or {}
            ep = refs.get("epss") or {}
            kev_s = (refs.get("kev") or {}).get("state", "unknown")
            epss_txt = (
                f"{ep['value'] * 100:.1f}%"
                + (f" ({ep['delta_7d'] * 100:+.1f})" if ep.get("delta_7d") is not None else "")
                if ep.get("value") is not None
                else "non récupéré"
            )
            e_cls = {"confirmed": "b-red", "likely": "b-amb", "poc": "b-blu"}.get(expl.get("level"), "b-gry")
            parts.append(
                f"""<tr>
                    <td><strong>{_linkify_cves_html(s['signal_key'])}</strong><br><span class="muted">{_linkify_cves_html((s.get('title_plain') or s['title'])[:95])}</span></td>
                    <td>{html.escape(prod.get('vendor') or '—')} / <strong>{html.escape(prod.get('name') or '—')}</strong></td>
                    <td><span class="badge {e_cls}">{html.escape(_EXPL_FR.get(expl.get('level'), '—'))}</span><br><span class="muted">{html.escape((expl.get('why') or '')[:70])}</span></td>
                    <td><strong>{html.escape(_IMP_FR.get(imp.get('level'), '—'))}</strong><br><span class="muted">{html.escape((imp.get('why') or '')[:60])}</span></td>
                    <td class="small">KEV : <strong>{html.escape(kev_s)}</strong><br>EPSS : {html.escape(epss_txt)}</td>
                </tr>"""
            )
        return "\n".join(parts)

    banners_html = ""
    if health.get("banners"):
        banners_html = '<div class="banner">' + "<br>".join(html.escape(b["message"]) for b in health["banners"]) + "</div>"

    exec_html = ""
    exec_sum = health.get("exec_summary")
    if exec_sum and exec_sum.get("headline_fr"):
        news_items = exec_sum.get("whats_new_fr") or []
        news_html = (
            "<ul>" + "".join(f"<li>{_linkify_cves_html(str(x))}</li>" for x in news_items) + "</ul>"
            if news_items
            else ""
        )
        watch_html = (
            f'<div class="exec-watch"><strong>À surveiller (24–72 h) :</strong> {_linkify_cves_html(exec_sum["watch_focus_fr"])}</div>'
            if exec_sum.get("watch_focus_fr")
            else ""
        )
        meta = " · ".join(x for x in [exec_sum.get("label") or "Synthèse IA (à vérifier avec les preuves)", exec_sum.get("model") or "", (exec_sum.get("generated_at") or "").replace("T", " ")[:16]] if x)
        exec_html = f"""<div class="exec-ai">
    <div class="exec-meta">{html.escape(meta)}</div>
    <div class="exec-head">Briefing IA : {_linkify_cves_html(exec_sum["headline_fr"])}</div>
    <p>{_linkify_cves_html(exec_sum.get("overview_fr") or "")}</p>
    {news_html}
    {watch_html}
  </div>"""

    camp_html = ""
    camp_obj = health.get("campaigns") or {}
    camp_list = camp_obj.get("campaigns") if isinstance(camp_obj, dict) else []
    if camp_list:
        items_html = "".join(
            f"<li><strong>{html.escape(c.get('title_fr', ''))}</strong> ({html.escape(c.get('theme_fr', ''))}) — "
            f"{_linkify_cves_html(c.get('summary_fr', ''))} "
            f"({', '.join(_linkify_cves_html(x) for x in (c.get('cve_ids') or []))})</li>"
            for c in camp_list[:4]
        )
        camp_html = f'<div class="exec-ai" style="border-left-color:#9B4500"><div class="exec-meta" style="color:#9B4500">Campagnes thématiques corrélées (IA)</div><ul>{items_html}</ul></div>'

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>VigiSignal v3 — Synthèse de veille</title>
<style>
  @page {{ size: A4; margin: 13mm; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #1B1C1A; background: #FBF9F5; margin: 0; font-size: 10.5px; line-height: 1.4; }}
  a.cve-link {{ color: #396200; text-decoration: none; font-weight: 600; }}
  .header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #396200; padding-bottom: 8px; margin-bottom: 10px; }}
  h1 {{ margin: 0; font-size: 18px; color: #1B1C1A; }}
  .sub {{ color: #43493A; font-size: 9.5px; }}
  .banner {{ background: #FFDBCA; border: 1px solid #9B4500; color: #682C00; padding: 6px 9px; border-radius: 6px; margin-bottom: 10px; font-size: 9.5px; }}
  .exec-ai {{ background: #FFFFFF; border: 1px solid #C3C9B5; border-left: 4px solid #396200; border-radius: 8px; padding: 8px 11px; margin-bottom: 10px; font-size: 9.8px; }}
  .exec-meta {{ font-size: 8px; text-transform: uppercase; letter-spacing: 0.04em; color: #396200; font-weight: 700; margin-bottom: 3px; }}
  .exec-head {{ font-size: 11px; font-weight: 800; margin-bottom: 3px; color: #1B1C1A; }}
  .exec-ai p {{ margin: 3px 0 5px; }}
  .exec-ai ul {{ margin: 3px 0 5px 16px; padding: 0; }}
  .exec-ai li {{ margin-bottom: 2px; }}
  .exec-watch {{ font-size: 9.3px; color: #1B1C1A; background: #F5F3EF; border: 1px solid #C3C9B5; border-radius: 5px; padding: 5px 7px; margin-top: 5px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-bottom: 10px; }}
  .kpi {{ border: 1px solid #C3C9B5; border-radius: 8px; padding: 6px 8px; background: #FFFFFF; }}
  .kpi .lbl {{ font-size: 8px; text-transform: uppercase; color: #43493A; font-weight: 700; }}
  .kpi .val {{ font-size: 16px; font-weight: 800; color: #1B1C1A; }}
  h2 {{ font-size: 12px; margin: 12px 0 6px; border-left: 3px solid #396200; padding-left: 7px; color: #1B1C1A; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 10px; background: #FFFFFF; }}
  th, td {{ border: 1px solid #C3C9B5; padding: 5px 6px; text-align: left; vertical-align: top; }}
  th {{ background: #F5F3EF; font-size: 8.5px; text-transform: uppercase; color: #43493A; }}
  .muted {{ color: #43493A; font-size: 8.5px; }}
  .small {{ font-size: 9px; }}
  .badge {{ display: inline-block; padding: 1px 6px; border-radius: 999px; font-weight: 700; font-size: 8.5px; color: #fff; }}
  .b-red {{ background: #BA1A1A; }} .b-amb {{ background: #9B4500; }} .b-blu {{ background: #396200; }} .b-gry {{ background: #737968; }}
  footer {{ margin-top: 12px; border-top: 1px solid #C3C9B5; padding-top: 5px; color: #43493A; font-size: 8.5px; }}
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>VigiSignal v3 — Veille globale des signaux faibles</h1>
      <div class="sub">Générée le {html.escape(health.get('generated_at', ''))} · Règles {html.escape(health.get('rules_version', ''))} · KEV complet : {health.get('kev_catalog_size', 0)} CVE</div>
    </div>
    <div class="sub" style="text-align:right">Sources OK : <strong>{ss.get('ok', 0)}/{ss.get('enabled', 0)}</strong><br>EPSS : {html.escape(health.get('latest_epss_date') or 'non récupéré')}</div>
  </div>
  {banners_html}
  {exec_html}
  {camp_html}
  <div class="kpis">
    <div class="kpi"><div class="lbl">Signal précoce</div><div class="val">{len(early)}</div></div>
    <div class="kpi"><div class="lbl">Confirmé exploité</div><div class="val">{len(confirmed)}</div></div>
    <div class="kpi"><div class="lbl">Contexte (filtré)</div><div class="val">{context_cnt}</div></div>
    <div class="kpi"><div class="lbl">KEV complet</div><div class="val">{health.get('kev_catalog_size', 0)}</div></div>
  </div>
  <h2>Signal précoce (avant KEV)</h2>
  <table><thead><tr><th>CVE / Titre</th><th>Produit</th><th>Exploitation</th><th>Impact</th><th>Références</th></tr></thead><tbody>{_rows(early, 20)}</tbody></table>
  <h2>Confirmé exploité (KEV &amp; sources structurées)</h2>
  <table><thead><tr><th>CVE / Titre</th><th>Produit</th><th>Exploitation</th><th>Impact</th><th>Références</th></tr></thead><tbody>{_rows(confirmed, 20)}</tbody></table>
  <footer>VigiSignal v3 · Arbre de décision explicite à 2 dimensions (Exploitation + Impact), 3 files, zéro bonus d'absence.</footer>
</body>
</html>"""


def export_brief_pdf(signals: list[dict[str, Any]], health: dict[str, Any], output_path: Path, chrome_bin: str = "/usr/bin/google-chrome") -> bool:
    chrome = Path(chrome_bin)
    if not chrome.exists():
        return False
    output_path.parent.mkdir(parents=True, exist_ok=True)
    html_content = _build_printable_html(signals, health)
    with tempfile.NamedTemporaryFile("w", suffix=".html", encoding="utf-8", delete=False) as tmp:
        tmp.write(html_content)
        tmp_path = Path(tmp.name)
    try:
        proc = subprocess.run(
            [
                str(chrome),
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--no-pdf-header-footer",
                f"--print-to-pdf={output_path}",
                f"file://{tmp_path}",
            ],
            capture_output=True,
            text=True,
            timeout=45,
        )
        return proc.returncode == 0 and output_path.exists() and output_path.stat().st_size > 1000
    except Exception:
        return False
    finally:
        tmp_path.unlink(missing_ok=True)
