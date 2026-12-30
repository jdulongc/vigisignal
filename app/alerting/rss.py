"""Générateur de flux RSS 2.0 des signaux imminents (et émergents optionnels)."""

from __future__ import annotations

from datetime import datetime, timezone
from email.utils import format_datetime
from typing import Any
from xml.sax.saxutils import escape


def _rfc822(raw: str | None) -> str:
    if raw:
        s = raw.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return format_datetime(dt.astimezone(timezone.utc))
        except Exception:
            pass
    return format_datetime(datetime.now(timezone.utc))


def build_rss_feed(
    signals: list[dict[str, Any]],
    *,
    title: str = "VigiSignal — Signaux imminents",
    link: str = "https://vigisignal.local/",
    description: str = "Flux RSS des vulnérabilités à fort score de signal faible (pré-KEV / pré-CERT-FR).",
    min_level: str = "Imminent",
) -> str:
    allowed = {"Imminent"} if min_level == "Imminent" else {"Imminent", "Émergent"}
    filtered = [s for s in signals if s.get("level") in allowed][:50]

    items_xml: list[str] = []
    for s in filtered:
        key = escape(str(s["signal_key"]))
        item_title = escape(f"[{s['level']} · {s['score']}/100] {s['title']}")
        root = f"{s.get('root_vendor') or ''} / {s.get('root_product') or ''}".strip(" /")
        down = ", ".join(s.get("downstream_vendors") or [])
        reasons = "; ".join((s.get("score_breakdown") or {}).get("reasons") or [])
        desc_parts = [
            f"Composant racine : {root or 'Inconnu'}",
            f"Éditeurs aval : {down}" if down else "",
            f"CVSS : {s.get('cvss_score') or 'n/a'} | EPSS : {round((s.get('epss_score') or 0)*100, 2)}% (Δ7j: {round((s.get('epss_delta_7d') or 0)*100, 2):+.2f} pts)",
            f"Pré-KEV : {'Oui' if s.get('is_pre_kev') else 'Non'} | Pré-CERT-FR : {'Oui' if s.get('is_pre_certfr') else 'Non'}",
            f"Justification : {reasons}" if reasons else "",
            str(s.get("summary") or "")[:400],
        ]
        desc = escape("\n".join(p for p in desc_parts if p))
        item_link = escape(
            f"https://nvd.nist.gov/vuln/detail/{s['cve_id']}"
            if s.get("cve_id")
            else f"{link.rstrip('/')}/?signal={key}"
        )
        items_xml.append(
            f"""    <item>
      <title>{item_title}</title>
      <link>{item_link}</link>
      <guid isPermaLink="false">vigisignal:{key}:{s['level']}</guid>
      <pubDate>{_rfc822(s.get('last_seen_at') or s.get('first_published_at'))}</pubDate>
      <category>{escape(str(s['level']))}</category>
      <description>{desc}</description>
    </item>"""
        )

    return f"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>{escape(title)}</title>
    <link>{escape(link)}</link>
    <description>{escape(description)}</description>
    <language>fr-fr</language>
    <lastBuildDate>{format_datetime(datetime.now(timezone.utc))}</lastBuildDate>
{chr(10).join(items_xml)}
  </channel>
</rss>
"""
