"""Générateur de flux RSS 2.0 VigiSignal v3 (file Signal précoce + Confirmé exploité optionnel)."""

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
    title: str = "VigiSignal v3 — Signaux précoces",
    link: str = "https://jdulongc.github.io/vigisignal/",
    description: str = "Flux RSS des signaux précoces (pré-KEV) et exploitations confirmées détectés par VigiSignal v3.",
    include_confirmed: bool = False,
) -> str:
    allowed = {"early_signal", "confirmed_exploited"} if include_confirmed else {"early_signal"}
    filtered = [s for s in signals if s.get("lane") in allowed][:50]

    items_xml: list[str] = []
    for s in filtered:
        key = escape(str(s["signal_key"]))
        lane_fr = "Confirmé exploité" if s.get("lane") == "confirmed_exploited" else "Signal précoce"
        title_txt = s.get("title_plain") or s.get("title") or s["signal_key"]
        item_title = escape(f"[{lane_fr}] {s['signal_key']} — {title_txt}")
        prod = s.get("product") or {}
        expl = s.get("exploitation") or {}
        imp = s.get("impact") or {}
        refs = s.get("status_refs") or {}
        epss = refs.get("epss") or {}
        epss_txt = (
            f"{epss['value'] * 100:.1f} %"
            + (f" (Δ7j {epss['delta_7d'] * 100:+.1f} pts)" if epss.get("delta_7d") is not None else "")
            if epss.get("value") is not None
            else "non récupéré"
        )
        desc_parts = [
            f"Produit : {prod.get('vendor') or 'Inconnu'} / {prod.get('name') or 'Non identifié'}",
            f"Exploitation : {expl.get('level')} — {expl.get('why')}",
            f"Impact : {imp.get('level')} — {imp.get('why')}",
            f"KEV : {(refs.get('kev') or {}).get('state', 'unknown')} | EPSS : {epss_txt}",
            str(s.get("summary") or "")[:400],
        ]
        desc = escape("\n".join(p for p in desc_parts if p))
        cve = s.get("cve_id")
        item_link = escape(
            f"https://nvd.nist.gov/vuln/detail/{str(cve).upper()}"
            if cve and str(cve).upper().startswith("CVE-")
            else f"{link.rstrip('/')}/#/signal/{key}"
        )
        items_xml.append(
            f"""    <item>
      <title>{item_title}</title>
      <link>{item_link}</link>
      <guid isPermaLink="false">vigisignal:{key}:{s.get('lane')}</guid>
      <pubDate>{_rfc822(s.get('last_seen_at') or s.get('first_published_at'))}</pubDate>
      <category>{escape(lane_fr)}</category>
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
