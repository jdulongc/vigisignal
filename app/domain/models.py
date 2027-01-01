"""Modèles typés du domaine VigiSignal v3."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class RawItem:
    source_id: str
    external_id: str
    title: str
    summary: str = ""
    url: str = ""
    cve_ids: list[str] = field(default_factory=list)
    published_at: str | None = None
    modified_at: str | None = None
    vendor_hint: str | None = None
    product_hint: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cwes: list[str] = field(default_factory=list)
    cpes: list[str] = field(default_factory=list)
    purls: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    structured_flags: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "external_id": self.external_id,
            "title": self.title,
            "summary": self.summary,
            "url": self.url,
            "cve_ids": self.cve_ids,
            "published_at": self.published_at,
            "modified_at": self.modified_at,
            "vendor_hint": self.vendor_hint,
            "product_hint": self.product_hint,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "cwes": self.cwes,
            "cpes": self.cpes,
            "purls": self.purls,
            "tags": self.tags,
            "structured_flags": self.structured_flags,
            "raw": self.raw,
        }


@dataclass
class AttributionResult:
    root_vendor: str
    root_product: str
    root_cpe: str | None
    root_purl: str | None
    attribution_source: str  # osv_purl | cpe | cna | dictionary | vendor_hint | unknown
    downstream_vendors: list[str] = field(default_factory=list)
    downstream_entries: list[dict[str, Any]] = field(default_factory=list)
    canonical_key: str = ""
    ambiguous: bool = False
    contradictions: list[dict[str, str]] = field(default_factory=list)
