"""Diffusion d'alertes webhooks (Slack, Teams, Discord, JSON générique) avec déduplication stricte."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import httpx

from app.config import Settings
from app.storage.repositories import Repository


def compute_content_hash(signal: dict[str, Any]) -> str:
    payload = {
        "signal_key": signal["signal_key"],
        "level": signal["level"],
        "score_bucket": int(signal["score"]) // 5,
        "in_kev": bool(signal.get("in_kev")),
        "in_certfr": bool(signal.get("in_certfr")),
        "has_nuclei": bool(signal.get("has_nuclei")),
        "has_active_exploitation": bool(signal.get("has_active_exploitation")),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:20]


def _target_hash(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]


def format_slack_payload(signal: dict[str, Any]) -> dict[str, Any]:
    reasons = "\n".join(f"• {r}" for r in ((signal.get("score_breakdown") or {}).get("reasons") or [])[:5])
    root = f"{signal.get('root_vendor') or 'Inconnu'} / {signal.get('root_product') or 'Non identifié'}"
    down = ", ".join(signal.get("downstream_vendors") or []) or "—"
    return {
        "text": f"VigiSignal [{signal['level']} · {signal['score']}/100] {signal['title']}",
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"🚨 [{signal['level']} · {signal['score']}/100] {signal['signal_key']}"},
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*{signal['title'][:180]}*"},
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Composant racine*\n{root}"},
                    {"type": "mrkdwn", "text": f"*Éditeurs aval*\n{down}"},
                    {"type": "mrkdwn", "text": f"*CVSS / EPSS*\n{signal.get('cvss_score') or 'n/a'} / {round((signal.get('epss_score') or 0)*100, 1)}%"},
                    {"type": "mrkdwn", "text": f"*Statut*\n{'Pré-KEV' if signal.get('is_pre_kev') else 'KEV'} · {'Pré-CERT-FR' if signal.get('is_pre_certfr') else 'CERT-FR'}"},
                ],
            },
            {
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": reasons or "Signal faible détecté"}],
            },
        ],
    }


def format_teams_payload(signal: dict[str, Any]) -> dict[str, Any]:
    reasons = "\n".join(f"- {r}" for r in ((signal.get("score_breakdown") or {}).get("reasons") or [])[:5])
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
                            "text": f"VigiSignal [{signal['level']} · {signal['score']}/100] {signal['signal_key']}",
                        },
                        {"type": "TextBlock", "text": signal["title"][:200], "wrap": True},
                        {
                            "type": "FactSet",
                            "facts": [
                                {"title": "Racine", "value": f"{signal.get('root_vendor') or '—'} / {signal.get('root_product') or '—'}"},
                                {"title": "Éditeurs aval", "value": ", ".join(signal.get("downstream_vendors") or []) or "—"},
                                {"title": "CVSS", "value": str(signal.get("cvss_score") or "n/a")},
                                {"title": "EPSS (Δ7j)", "value": f"{round((signal.get('epss_score') or 0)*100,1)}% ({round((signal.get('epss_delta_7d') or 0)*100,2):+.2f})"},
                            ],
                        },
                        {"type": "TextBlock", "text": reasons or "Signal faible détecté", "wrap": True, "size": "Small"},
                    ],
                },
            }
        ],
    }


def format_discord_payload(signal: dict[str, Any]) -> dict[str, Any]:
    color = 0xE11D48 if signal["level"] == "Imminent" else 0xF59E0B
    reasons = "\n".join(f"• {r}" for r in ((signal.get("score_breakdown") or {}).get("reasons") or [])[:5])
    return {
        "embeds": [
            {
                "title": f"[{signal['level']} · {signal['score']}/100] {signal['title'][:180]}",
                "color": color,
                "fields": [
                    {"name": "Composant racine", "value": f"{signal.get('root_vendor') or '—'} / {signal.get('root_product') or '—'}", "inline": True},
                    {"name": "Éditeurs aval", "value": ", ".join(signal.get("downstream_vendors") or []) or "—", "inline": True},
                    {"name": "CVSS / EPSS", "value": f"{signal.get('cvss_score') or 'n/a'} / {round((signal.get('epss_score') or 0)*100,1)}%", "inline": True},
                    {"name": "Justifications", "value": (reasons or "Signal faible")[:1000], "inline": False},
                ],
            }
        ]
    }


def format_generic_payload(signal: dict[str, Any]) -> dict[str, Any]:
    return {
        "source": "vigisignal-v2",
        "signal_key": signal["signal_key"],
        "cve_id": signal.get("cve_id"),
        "title": signal["title"],
        "score": signal["score"],
        "level": signal["level"],
        "root_vendor": signal.get("root_vendor"),
        "root_product": signal.get("root_product"),
        "root_cpe": signal.get("root_cpe"),
        "root_purl": signal.get("root_purl"),
        "downstream_vendors": signal.get("downstream_vendors") or [],
        "is_pre_kev": signal.get("is_pre_kev"),
        "is_pre_certfr": signal.get("is_pre_certfr"),
        "cvss_score": signal.get("cvss_score"),
        "epss_score": signal.get("epss_score"),
        "epss_delta_7d": signal.get("epss_delta_7d"),
        "reasons": (signal.get("score_breakdown") or {}).get("reasons") or [],
    }


def format_payload(channel: str, signal: dict[str, Any]) -> dict[str, Any]:
    if channel == "slack":
        return format_slack_payload(signal)
    if channel == "teams":
        return format_teams_payload(signal)
    if channel == "discord":
        return format_discord_payload(signal)
    return format_generic_payload(signal)


class AlertDispatcher:
    """Envoie les alertes dédupliquées sur les webhooks configurés."""

    def __init__(self, settings: Settings, repo: Repository) -> None:
        self.settings = settings
        self.repo = repo

    def _configured_targets(self, extra_targets: dict[str, str] | None = None) -> list[tuple[str, str]]:
        targets: list[tuple[str, str]] = []
        mapping = {
            "slack": self.settings.slack_webhook,
            "teams": self.settings.teams_webhook,
            "discord": self.settings.discord_webhook,
            "generic": self.settings.generic_webhook,
        }
        if extra_targets:
            mapping.update({k: v for k, v in extra_targets.items() if v})
        for ch, url in mapping.items():
            if url:
                targets.append((ch, url))
        return targets

    def dispatch(
        self,
        *,
        min_score: int = 58,
        dry_run: bool = False,
        extra_targets: dict[str, str] | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        targets = self._configured_targets(extra_targets)
        signals = self.repo.list_signals(min_score=min_score, limit=limit)
        sent = skipped_dup = errors = 0
        details: list[dict[str, Any]] = []

        if not targets:
            return {
                "configured_channels": [],
                "candidates": len(signals),
                "sent": 0,
                "skipped_duplicate": 0,
                "errors": 0,
                "dry_run": dry_run,
                "details": [],
            }

        with httpx.Client(timeout=10.0) as client:
            for ch, url in targets:
                th = _target_hash(url)
                for sig in signals:
                    chash = compute_content_hash(sig)
                    if self.repo.has_recent_alert(
                        ch,
                        th,
                        sig["signal_key"],
                        sig["level"],
                        chash,
                        cooldown_hours=self.settings.alert_cooldown_hours,
                    ):
                        skipped_dup += 1
                        continue
                    payload = format_payload(ch, sig)
                    if dry_run:
                        self.repo.record_alert_delivery(ch, th, sig["signal_key"], sig["level"], chash, "dry_run", 0)
                        sent += 1
                        details.append({"channel": ch, "signal_key": sig["signal_key"], "status": "dry_run"})
                        continue
                    try:
                        resp = client.post(url, json=payload)
                        ok = 200 <= resp.status_code < 300
                        status = "sent" if ok else "error"
                        self.repo.record_alert_delivery(
                            ch, th, sig["signal_key"], sig["level"], chash, status, resp.status_code
                        )
                        if ok:
                            sent += 1
                        else:
                            errors += 1
                        details.append({"channel": ch, "signal_key": sig["signal_key"], "status": status, "code": resp.status_code})
                    except Exception as exc:
                        self.repo.record_alert_delivery(ch, th, sig["signal_key"], sig["level"], chash, "error", None)
                        errors += 1
                        details.append({"channel": ch, "signal_key": sig["signal_key"], "status": "error", "error": str(exc)[:120]})

        return {
            "configured_channels": [ch for ch, _ in targets],
            "candidates": len(signals),
            "sent": sent,
            "skipped_duplicate": skipped_dup,
            "errors": errors,
            "dry_run": dry_run,
            "details": details,
        }
