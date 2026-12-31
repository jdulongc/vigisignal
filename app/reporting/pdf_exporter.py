"""Export PDF de la note exécutive via Google Chrome headless."""

from __future__ import annotations

import html
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,})\b", re.IGNORECASE)


def _linkify_cves_html(text: str) -> str:
    escaped = html.escape(str(text or ""))
    return _CVE_RE.sub(
        lambda m: (
            f'<a class="cve-link" href="https://nvd.nist.gov/vuln/detail/{m.group(1).upper()}">'
            f"{m.group(1).upper()}</a>"
        ),
        escaped,
    )


def _build_printable_html(brief: dict[str, Any]) -> str:
    ov = brief["overview"]
    ds = brief.get("delta_summary") or {}
    lts = brief.get("lead_times_summary") or {}

    def _rows(sigs: list[dict[str, Any]], max_n: int = 10) -> str:
        if not sigs:
            return '<tr><td colspan="5" class="muted">Aucun signal dans cette section.</td></tr>'
        parts: list[str] = []
        for s in sigs[:max_n]:
            lvl = s["level"]
            badge_cls = {
                "Imminent": "badge-imm",
                "Émergent": "badge-em",
                "Surveillance": "badge-su",
            }.get(lvl, "badge-fa")
            root = html.escape(f"{s.get('root_vendor') or '—'} / {s.get('root_product') or '—'}")
            down = html.escape(", ".join(s.get("downstream_vendors") or []) or "—")
            epss = f"{(s['epss_score']*100):.1f}%" if s.get("epss_score") is not None else "n/a"
            d7 = f" ({s['epss_delta_7d']*100:+.1f})" if s.get("epss_delta_7d") is not None else ""
            reasons = _linkify_cves_html("; ".join(((s.get("score_breakdown") or {}).get("reasons") or [])[:3]))
            key_html = _linkify_cves_html(s["signal_key"])
            cve_raw = str(s.get("cve_id") or "")
            if cve_raw and _CVE_RE.fullmatch(cve_raw) and not _CVE_RE.fullmatch(str(s["signal_key"])):
                key_html += f' ({_linkify_cves_html(cve_raw)})'
            parts.append(
                f"""<tr>
                    <td><strong>{key_html}</strong><br><span class="muted">{_linkify_cves_html(s['title'][:85])}</span></td>
                    <td><span class="badge {badge_cls}">{html.escape(lvl)} {s['score']}</span></td>
                    <td>{root}<br><span class="muted">Aval : {down}</span></td>
                    <td>CVSS {s.get('cvss_score') or 'n/a'}<br>EPSS {epss}{d7}</td>
                    <td class="small">{reasons or '—'}</td>
                </tr>"""
            )
        return "\n".join(parts)

    posture_cls = {
        "Critique": "posture-crit",
        "Élevée": "posture-high",
        "Modérée": "posture-mod",
    }.get(brief["posture"], "posture-low")

    pa = brief.get("posture_analysis") or {}
    drivers_html = "".join(
        f"""<div class="drv"><div class="drv-t">{html.escape(d['title'])}</div><div class="drv-h">{html.escape(d['headline'])}</div>"""
        + "".join(f'<div class="drv-m"><span>{html.escape(m["label"])}</span><strong>{_linkify_cves_html(m["value"])}</strong></div>' for m in (d.get("metrics") or [])[:4])
        + "</div>"
        for d in (pa.get("risk_drivers") or [])
    )
    recs_html = "".join(
        f'<li><strong>[{html.escape(r["priority"])}]</strong> {_linkify_cves_html(r["action"])}</li>'
        for r in (pa.get("recommendations") or [])
    )

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>VigiSignal v2 — Note de synthèse exécutive</title>
<style>
  @page {{ size: A4; margin: 14mm; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; font-size: 11px; line-height: 1.4; }}
  a.cve-link {{ color: #1d4ed8; text-decoration: none; }}
  .header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 10px; margin-bottom: 12px; gap: 12px; }}
  h1 {{ margin: 0; font-size: 19px; letter-spacing: -0.02em; }}
  .subtitle {{ color: #475569; margin-top: 3px; font-size: 10.5px; }}
  .posture {{ padding: 6px 12px; border-radius: 6px; font-weight: 700; font-size: 11.5px; color: #fff; white-space: nowrap; text-align: right; }}
  .posture-crit {{ background: #be123c; }}
  .posture-high {{ background: #c2410c; }}
  .posture-mod {{ background: #a16207; }}
  .posture-low {{ background: #15803d; }}
  .narrative {{ background: #f1f5f9; border-left: 3px solid #2563eb; padding: 8px 10px; margin-bottom: 12px; font-size: 10.5px; color: #1e293b; }}
  .drvs {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; margin-bottom: 12px; }}
  .drv {{ border: 1px solid #cbd5e1; border-radius: 6px; padding: 7px 9px; background: #f8fafc; }}
  .drv-t {{ font-size: 9px; text-transform: uppercase; color: #64748b; font-weight: 700; }}
  .drv-h {{ font-size: 11.5px; font-weight: 700; margin: 2px 0 4px; color: #0f172a; }}
  .drv-m {{ display: flex; justify-content: space-between; font-size: 9.5px; border-top: 1px dashed #e2e8f0; padding: 2px 0; }}
  .recs {{ margin: 0 0 12px; padding-left: 16px; font-size: 10px; }}
  .recs li {{ margin-bottom: 2px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-bottom: 12px; }}
  .kpi {{ border: 1px solid #cbd5e1; border-radius: 6px; padding: 7px 9px; background: #f8fafc; }}
  .kpi .lbl {{ font-size: 8.5px; text-transform: uppercase; color: #64748b; font-weight: 600; }}
  .kpi .val {{ font-size: 16px; font-weight: 700; margin-top: 2px; color: #0f172a; }}
  h2 {{ font-size: 12.5px; margin: 12px 0 6px; border-left: 3px solid #2563eb; padding-left: 8px; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 10px; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 5px 6px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; font-size: 9px; text-transform: uppercase; color: #334155; }}
  .muted {{ color: #64748b; font-size: 9px; }}
  .small {{ font-size: 9px; }}
  .badge {{ display: inline-block; padding: 2px 6px; border-radius: 4px; font-weight: 700; font-size: 9px; color: #fff; }}
  .badge-imm {{ background: #be123c; }}
  .badge-em {{ background: #d97706; }}
  .badge-su {{ background: #2563eb; }}
  .badge-fa {{ background: #64748b; }}
  footer {{ margin-top: 14px; border-top: 1px solid #cbd5e1; padding-top: 6px; color: #64748b; font-size: 9px; }}
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>VigiSignal v2 — Synthèse exécutive des menaces</h1>
      <div class="subtitle">Veille prédictive des signaux faibles pré-KEV &amp; pré-CERT-FR · Générée le {html.escape(brief['generated_at'])}</div>
      <div class="subtitle">{html.escape(brief['posture_detail'])}</div>
    </div>
    <div class="posture {posture_cls}">Posture : {html.escape(brief['posture'])}<br><span style="font-size:10px;font-weight:500">Tension {pa.get('tension_index', 'n/a')}/100 · {html.escape(pa.get('trend', 'Stable'))}</span></div>
  </div>
  {f'<div class="narrative">{_linkify_cves_html(pa["executive_narrative"])}</div>' if pa.get("executive_narrative") else ''}
  <div class="kpis">
    <div class="kpi"><div class="lbl">Signaux suivis</div><div class="val">{ov['total_signals']}</div></div>
    <div class="kpi"><div class="lbl">Imminents (≥58)</div><div class="val">{ov['levels'].get('Imminent', 0)}</div></div>
    <div class="kpi"><div class="lbl">Pré-KEV prioritaires</div><div class="val">{ov['pre_kev_priority']}</div></div>
    <div class="kpi"><div class="lbl">Santé des sources</div><div class="val">{ov['sources_ok']}/{ov['sources_enabled']}</div></div>
    <div class="kpi"><div class="lbl">Émergents (40–57)</div><div class="val">{ov['levels'].get('Émergent', 0)}</div></div>
    <div class="kpi"><div class="lbl">Activité 24 h / 72 h</div><div class="val">{pa.get('activity_24h_count', 0)} / {pa.get('activity_72h_count', 0)}</div></div>
    <div class="kpi"><div class="lbl">Delta (+nouv / prom.)</div><div class="val">+{ds.get('new_count', 0)} / {ds.get('promoted_count', 0)}</div></div>
    <div class="kpi"><div class="lbl">Avance méd. pré-CERT-FR</div><div class="val">{lts.get('median_lead_before_certfr_hours') or 'n/a'} h</div></div>
  </div>
  {f'<h2>Diagnostic de posture</h2><div class="drvs">{drivers_html}</div>' if drivers_html else ''}
  {f'<h2>Plan d&#39;action SOC recommandé</h2><ul class="recs">{recs_html}</ul>' if recs_html else ''}

  <h2>1. Urgences 24 h — Signaux imminents</h2>
  <table>
    <thead><tr><th>Signal</th><th>Score</th><th>Composant racine / Aval</th><th>CVSS / EPSS</th><th>Justifications</th></tr></thead>
    <tbody>{_rows(brief['urgences_24h'], 10)}</tbody>
  </table>

  <h2>2. Dernières détections (24 h / 72 h)</h2>
  <table>
    <thead><tr><th>Signal</th><th>Score</th><th>Composant racine / Aval</th><th>CVSS / EPSS</th><th>Justifications</th></tr></thead>
    <tbody>{_rows(brief.get('recent_24h') or [], 8)}</tbody>
  </table>

  <h2>3. Anticipation pré-KEV 72 h</h2>
  <table>
    <thead><tr><th>Signal</th><th>Score</th><th>Composant racine / Aval</th><th>CVSS / EPSS</th><th>Justifications</th></tr></thead>
    <tbody>{_rows(brief['anticipation_pre_kev_72h'], 10)}</tbody>
  </table>

  <footer>
    VigiSignal v2 — Rapport autonome généré localement. Séparation composant racine (CPE/PURL) vs éditeurs aval et atténuation anti-bruit des anciennes CVE rééditées.
  </footer>
</body>
</html>"""


def export_brief_pdf(brief: dict[str, Any], output_path: Path, chrome_bin: str = "/usr/bin/google-chrome") -> bool:
    """Rend la note exécutive en PDF via Chrome headless. Retourne True en cas de succès."""
    chrome = Path(chrome_bin)
    if not chrome.exists():
        return False
    output_path.parent.mkdir(parents=True, exist_ok=True)
    html_content = _build_printable_html(brief)
    with tempfile.NamedTemporaryFile(mode="w", suffix=".html", delete=False, encoding="utf-8") as tmp:
        tmp.write(html_content)
        tmp_path = Path(tmp.name)
    try:
        cmd = [
            str(chrome),
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--print-to-pdf-no-header",
            f"--print-to-pdf={output_path}",
            f"file://{tmp_path}",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
        return res.returncode == 0 and output_path.exists() and output_path.stat().st_size > 1000
    except Exception:
        return False
    finally:
        tmp_path.unlink(missing_ok=True)
