"""Diffusion d'alertes webhooks VigiSignal v3 — UNIQUEMENT sur transition d'état (constat 5.11).

- Aucun `score // 5`, aucune réémission automatique au bout de 24 h.
- Transitions alertables :
  - `new_early_signal`
  - `promoted_confirmed_exploited`
  - `kev_added`
  - `new_verified_poc`
- Ignore les signaux inactifs (zombies) et les signaux triés `noise`.
- Secrets webhook lus UNIQUEMENT depuis les variables d'environnement (constat 5.9).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import httpx

from app.config import Settings
from app.storage.database import utc_now_iso
from app.storage.v3_repository import V3Repository

_ALERTABLE_TRANSITIONS = {"kev_added", "lane_promoted", "new_poc", "advisory_modified"}


def _target_hash(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]


def detect_alert_transition(signal: dict[str, Any]) -> tuple[str, str] | None:
    """Retourne `(transition_type, dedup_hash)` si le signal justifie une alerte, sinon `None`."""
    if not signal.get("is_active", True):
        return None
    triage = signal.get("triage") or {}
    if triage.get("state") == "noise":
        return None

    lane = signal.get("lane")
    changes = signal.get("changes_since_last_run") or []
    change_types = {c.get("type") for c in changes if isinstance(c, dict)}

    transition: str | None = None
    if "kev_added" in change_types:
        transition = "kev_added"
    elif "lane_promoted" in change_types and lane == "confirmed_exploited":
        transition = "promoted_confirmed_exploited"
    elif "lane_promoted" in change_types and lane == "early_signal":
        transition = "new_early_signal"
    elif "new" in change_types and lane == "early_signal":
        transition = "new_early_signal"
    elif "new_poc" in change_types and lane in ("early_signal", "confirmed_exploited"):
        transition = "new_verified_poc"
    elif "advisory_modified" in change_types and lane in ("early_signal", "confirmed_exploited"):
        transition = "advisory_modified"
    else:
        return None

    payload = {
        "signal_key": signal["signal_key"],
        "transition": transition,
        "lane": lane,
        "kev_state": (signal.get("status_refs") or {}).get("kev", {}).get("state"),
    }
    dedup = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:24]
    return transition, dedup


def _cve_link(signal: dict[str, Any]) -> str:
    cve = signal.get("cve_id") or ""
    if str(cve).upper().startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{str(cve).upper()}"
    return ""


def _fmt_epss(signal: dict[str, Any]) -> str:
    ep = (signal.get("status_refs") or {}).get("epss") or {}
    val = ep.get("value")
    if val is None:
        return "non récupéré"
    d7 = ep.get("delta_7d")
    d_str = f" (Δ7j {d7 * 100:+.1f} pts)" if d7 is not None else ""
    return f"{val * 100:.1f} %{d_str}"


def format_slack_payload(signal: dict[str, Any], transition: str) -> dict[str, Any]:
    prod = signal.get("product") or {}
    expl = signal.get("exploitation") or {}
    imp = signal.get("impact") or {}
    link = _cve_link(signal)
    lane_fr = "Signal précoce" if signal.get("lane") == "early_signal" else "Confirmé exploité"
    title_txt = signal.get("title_plain") or signal.get("title") or signal["signal_key"]
    header_link = f"<{link}|{signal['signal_key']}>" if link else signal["signal_key"]
    return {
        "text": f"VigiSignal [{transition}] {signal['signal_key']} — {title_txt}",
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"VigiSignal · {lane_fr} · {transition}"},
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*{header_link}* — {title_txt[:180]}"},
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Produit*\n{prod.get('vendor') or '—'} / {prod.get('name') or '—'}"},
                    {"type": "mrkdwn", "text": f"*EPSS*\n{_fmt_epss(signal)}"},
                    {"type": "mrkdwn", "text": f"*Exploitation*\n{expl.get('level')} ({expl.get('why')})"},
                    {"type": "mrkdwn", "text": f"*Impact*\n{imp.get('level')} ({imp.get('why')})"},
                ],
            },
        ],
    }


def format_teams_payload(signal: dict[str, Any], transition: str) -> dict[str, Any]:
    prod = signal.get("product") or {}
    expl = signal.get("exploitation") or {}
    imp = signal.get("impact") or {}
    link = _cve_link(signal)
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "size": "Medium",
                            "weight": "Bolder",
                            "text": f"VigiSignal [{transition}] {signal['signal_key']}",
                        },
                        {"type": "TextBlock", "text": (signal.get("title_plain") or signal.get("title") or "")[:200], "wrap": True},
                        {
                            "type": "FactSet",
                            "facts": [
                                {"title": "Produit", "value": f"{prod.get('vendor') or '—'} / {prod.get('name') or '—'}"},
                                {"title": "Exploitation", "value": f"{expl.get('level')} — {expl.get('why')}"},
                                {"title": "Impact", "value": f"{imp.get('level')} — {imp.get('why')}"},
                                {"title": "EPSS", "value": _fmt_epss(signal)},
                            ] + ([{"title": "Lien NVD", "value": link}] if link else []),
                        },
                    ],
                },
            }
        ],
    }


def format_discord_payload(signal: dict[str, Any], transition: str) -> dict[str, Any]:
    prod = signal.get("product") or {}
    expl = signal.get("exploitation") or {}
    imp = signal.get("impact") or {}
    color = 0xE11D48 if signal.get("lane") == "confirmed_exploited" else 0xF59E0B
    embed: dict[str, Any] = {
        "title": f"[{transition}] {signal['signal_key']} — {(signal.get('title_plain') or signal.get('title') or '')[:150]}",
        "color": color,
        "fields": [
            {"name": "Produit", "value": f"{prod.get('vendor') or '—'} / {prod.get('name') or '—'}", "inline": True},
            {"name": "EPSS", "value": _fmt_epss(signal), "inline": True},
            {"name": "Exploitation", "value": f"{expl.get('level')} — {expl.get('why')}"[:200], "inline": False},
            {"name": "Impact", "value": f"{imp.get('level')} — {imp.get('why')}"[:200], "inline": False},
        ],
    }
    link = _cve_link(signal)
    if link:
        embed["url"] = link
    return {"embeds": [embed]}


class AlertDispatcher:
    """Envoie les webhooks uniquement sur transition d'état dédupliquée définitivement."""

    def __init__(self, settings: Settings, repo: V3Repository) -> None:
        self.settings = settings
        self.repo = repo

    def _targets(self) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        if self.settings.slack_webhook:
            out.append(("slack", self.settings.slack_webhook))
        if self.settings.teams_webhook:
            out.append(("teams", self.settings.teams_webhook))
        if self.settings.discord_webhook:
            out.append(("discord", self.settings.discord_webhook))
        if self.settings.generic_webhook:
            out.append(("generic", self.settings.generic_webhook))
        return out

    def _already_sent(self, channel: str, target_hash: str, signal_key: str, transition: str, content_hash: str) -> bool:
        with self.repo.db.session() as conn:
            r = conn.execute(
                """
                SELECT 1 FROM alert_deliveries
                WHERE channel = ? AND target_hash = ? AND signal_key = ?
                  AND alert_level = ? AND content_hash = ? AND status IN ('sent', 'dry_run')
                LIMIT 1
                """,
                (channel, target_hash, signal_key, transition, content_hash),
            ).fetchone()
            return r is not None

    def _record_delivery(
        self, channel: str, target_hash: str, signal_key: str, transition: str, content_hash: str, status: str, code: int | None
    ) -> None:
        with self.repo.db.session() as conn:
            conn.execute(
                """
                INSERT INTO alert_deliveries(channel, target_hash, signal_key, alert_level, content_hash, status, response_code, sent_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (channel, target_hash, signal_key, transition, content_hash, status, code, utc_now_iso()),
            )

    def dispatch(
        self,
        *,
        dry_run: bool = False,
        channels_override: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        targets = list(channels_override.items()) if channels_override is not None else self._targets()
        if not targets:
            return {"sent": 0, "skipped_duplicate": 0, "errors": 0, "note": "Aucun webhook configuré (variables d'environnement)."}

        signals = self.repo.list_signals_v3(limit=500)
        sent = 0
        skipped = 0
        errors = 0

        for sig in signals:
            tr = detect_alert_transition(sig)
            if not tr:
                continue
            transition, chash = tr
            for channel, url in targets:
                th = _target_hash(url)
                if self._already_sent(channel, th, sig["signal_key"], transition, chash):
                    skipped += 1
                    continue
                if dry_run:
                    self._record_delivery(channel, th, sig["signal_key"], transition, chash, "dry_run", None)
                    sent += 1
                    continue
                if channel == "slack":
                    body = format_slack_payload(sig, transition)
                elif channel == "teams":
                    body = format_teams_payload(sig, transition)
                elif channel == "discord":
                    body = format_discord_payload(sig, transition)
                else:
                    body = {"transition": transition, "signal": sig}
                try:
                    resp = httpx.post(url, json=body, timeout=10.0)
                    ok = 200 <= resp.status_code < 300
                    self._record_delivery(channel, th, sig["signal_key"], transition, chash, "sent" if ok else "error", resp.status_code)
                    if ok:
                        sent += 1
                    else:
                        errors += 1
                except Exception:
                    self._record_delivery(channel, th, sig["signal_key"], transition, chash, "error", None)
                    errors += 1

        return {"sent": sent, "skipped_duplicate": skipped, "errors": errors, "dry_run": dry_run}
