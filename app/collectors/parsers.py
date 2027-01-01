"""Parsers tolérants RSS/Atom/RDF et JSON pour toutes les sources VigiSignal v2."""

from __future__ import annotations

import html
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

from app.domain.models import RawItem

CVE_RE = re.compile(r"\bCVE[\-\u2010-\u2015\u2212]\d{4}[\-\u2010-\u2015\u2212]\d{4,7}\b", re.I)
CWE_RE = re.compile(r"\bCWE-\d+\b", re.I)
CVSS_RE = re.compile(r"\bCVSS(?:v[234](?:\.\d)?)?[:\s]*(?:score\s*)?([0-9](?:\.[0-9])?|10(?:\.0)?)\b", re.I)
ZDI_CAN_RE = re.compile(r"\bZDI-(?:CAN-\d{3,7}|\d{2,4}-\d{3,6})\b", re.I)
HTML_TAG_RE = re.compile(r"<[^>]+>")


def strip_html(text: str | None) -> str:
    if not text:
        return ""
    cleaned = HTML_TAG_RE.sub(" ", text)
    cleaned = html.unescape(cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def extract_cves(*texts: str | None) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for txt in texts:
        if not txt:
            continue
        for match in CVE_RE.findall(txt):
            cve = re.sub(r"[\u2010-\u2015\u2212]", "-", match).upper()
            if cve not in seen:
                seen.add(cve)
                out.append(cve)
    return out


def extract_cwes(*texts: str | None) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for txt in texts:
        if not txt:
            continue
        for match in CWE_RE.findall(txt):
            cwe = match.upper()
            if cwe not in seen:
                seen.add(cwe)
                out.append(cwe)
    return out


def extract_cvss(*texts: str | None) -> float | None:
    for txt in texts:
        if not txt:
            continue
        m = CVSS_RE.search(txt)
        if m:
            try:
                val = float(m.group(1))
                if 0.0 <= val <= 10.0:
                    return val
            except ValueError:
                continue
    return None


def normalize_date(raw: str | None) -> str | None:
    if not raw:
        return None
    s = str(raw).strip()
    if not s:
        return None
    # Format ISO
    iso_s = s.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso_s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    except Exception:
        pass
    # Format RFC 2822 (RSS)
    try:
        dt = parsedate_to_datetime(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    except Exception:
        pass
    # Format YYYY-MM-DD ou variantes courtes
    m = re.search(r"(\d{4}-\d{2}-\d{2})", s)
    if m:
        return f"{m.group(1)}T00:00:00+00:00"
    return None


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower() if "}" in tag else tag.lower()


def _parse_xml_tolerant(text: str) -> ET.Element | None:
    if not text or not text.strip():
        return None
    s = text.lstrip("\ufeff \t\r\n")
    try:
        return ET.fromstring(s)
    except ET.ParseError:
        # Nettoyage minimal d'entités HTML non-XML & caractères de contrôle
        sanitized = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s)
        sanitized = re.sub(r"&(?!amp;|lt;|gt;|quot;|apos;|#\d+;|#x[0-9a-fA-F]+;)", "&amp;", sanitized)
        try:
            return ET.fromstring(sanitized)
        except ET.ParseError:
            return None


def parse_rss_entries(text: str) -> list[dict[str, str]]:
    """Parse RSS 2.0, Atom 1.0 et RDF 1.0 en une liste uniforme de dictionnaires."""
    root = _parse_xml_tolerant(text)
    if root is None:
        return []
    entries: list[dict[str, str]] = []
    for elem in root.iter():
        lname = _local_name(elem.tag)
        if lname not in ("item", "entry"):
            continue
        title = ""
        link = ""
        summary = ""
        pub_date = ""
        guid = ""
        for child in elem:
            cname = _local_name(child.tag)
            ctext = (child.text or "").strip()
            if cname == "title" and not title:
                title = ctext
            elif cname == "link":
                href = child.attrib.get("href", "").strip()
                if href and not link:
                    rel = child.attrib.get("rel", "alternate")
                    if rel == "alternate" or not link:
                        link = href
                elif ctext and not link:
                    link = ctext
            elif cname in ("description", "summary", "encoded", "content") and len(ctext) > len(summary):
                summary = ctext
            elif cname in ("pubdate", "published", "updated", "date") and not pub_date:
                pub_date = ctext
            elif cname in ("guid", "id") and not guid:
                guid = ctext
        if not title and not link:
            continue
        entries.append(
            {
                "id": guid or link or title[:120],
                "title": strip_html(title),
                "link": link,
                "summary": strip_html(summary),
                "published_at": normalize_date(pub_date) or "",
            }
        )
    return entries


_NEGATED_EXPLOIT_RE = re.compile(
    r"\b(?:not|no|never|no known|none|unlikely|without|could be|may be|might be|potentially|can be|would allow|if)\b[^.]{0,48}\b(?:exploit(?:ed|ation)?|in the wild)\b",
    re.I,
)
_EXPLOIT_MENTION_RE = re.compile(
    r"\b(?:actively exploited|exploitation active|exploited in the wild|currently being exploited)\b",
    re.I,
)


def _has_positive_exploit_mention(text: str) -> bool:
    if not text or not _EXPLOIT_MENTION_RE.search(text):
        return False
    return not bool(_NEGATED_EXPLOIT_RE.search(text))


def parse_rss_generic(source_id: str, text: str, config: dict[str, Any]) -> list[RawItem]:
    max_items = int(config.get("max_items", 50))
    vendor_hint = config.get("vendor_hint")
    product_hint = config.get("product_hint")
    is_certfr_alert = bool(config.get("is_certfr")) and config.get("severity_hint") == "alert"
    items: list[RawItem] = []
    for entry in parse_rss_entries(text)[:max_items]:
        cves = extract_cves(entry["title"], entry["summary"], entry["link"])
        cwes = extract_cwes(entry["title"], entry["summary"])
        cvss = extract_cvss(entry["title"], entry["summary"])
        tags: list[str] = []
        sflags: dict[str, Any] = {}
        if config.get("is_certfr"):
            tags.append("certfr")
        if config.get("severity_hint"):
            tags.append(str(config["severity_hint"]))
        if is_certfr_alert:
            # Une Alerte CERT-FR (ANSSI) est une confirmation structurée d'exploitation active ou de menace critique avérée.
            sflags["active_exploitation"] = True
            sflags["exploitation_source"] = "certfr_alerte"
            tags.append("certfr_alerte")
        elif _has_positive_exploit_mention(entry["title"] + " " + entry["summary"]):
            # Simple indice textuel faible — ne déclenche JAMAIS `confirmed` ni de points d'armement.
            sflags["exploitation_mention"] = True
            tags.append("exploitation_mention")
        items.append(
            RawItem(
                source_id=source_id,
                external_id=entry["id"],
                title=entry["title"],
                summary=entry["summary"][:1500],
                url=entry["link"],
                cve_ids=cves,
                published_at=entry["published_at"] or None,
                vendor_hint=vendor_hint,
                product_hint=product_hint,
                cvss_score=cvss,
                cwes=cwes,
                tags=tags,
                structured_flags=sflags,
            )
        )
    return items


def parse_certfr_json_detail(payload: str) -> dict[str, Any]:
    """Extrait les CVE, dates et résumés enrichis depuis `/json/` ANSSI."""
    try:
        data = json.loads(payload)
    except Exception:
        return {}
    cves: list[str] = []
    for entry in data.get("cves", []) or []:
        name = entry.get("name") if isinstance(entry, dict) else str(entry)
        if name and CVE_RE.match(name):
            cves.append(name.upper())
    affected = []
    for sys_item in data.get("affected_systems", []) or []:
        if isinstance(sys_item, dict):
            desc = sys_item.get("description") or ""
            if desc:
                affected.append(desc)
    return {
        "cves": list(dict.fromkeys(cves)),
        "summary": strip_html(data.get("summary") or ""),
        "title": strip_html(data.get("title") or ""),
        "affected_systems": affected[:10],
        "reference": data.get("reference"),
        "published_at": normalize_date(data.get("revisions", [{}])[0].get("revision_date"))
        if data.get("revisions")
        else None,
    }


def parse_cisa_kev_catalog(text: str) -> list[dict[str, Any]]:
    """Parse 100 % du catalogue CISA KEV pour peupler la table durable `kev_catalog`."""
    data = json.loads(text)
    vulns = data.get("vulnerabilities", []) or []
    out: list[dict[str, Any]] = []
    for v in vulns:
        if not isinstance(v, dict):
            continue
        cve = str(v.get("cveID") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        out.append(
            {
                "cve_id": cve,
                "vendor_project": v.get("vendorProject") or None,
                "product": v.get("product") or None,
                "vulnerability_name": v.get("vulnerabilityName") or None,
                "date_added": (normalize_date(v.get("dateAdded")) or "")[:10] or None,
                "due_date": (normalize_date(v.get("dueDate")) or "")[:10] or None,
                "known_ransomware": 1 if str(v.get("knownRansomwareCampaignUse") or "").lower() == "known" else 0,
                "short_description": strip_html(v.get("shortDescription") or "")[:1500],
            }
        )
    return out


def parse_cisa_kev(source_id: str, text: str, config: dict[str, Any]) -> list[RawItem]:
    from datetime import timedelta as _td
    data = json.loads(text)
    vulns = data.get("vulnerabilities", []) or []
    vulns.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
    # Le catalogue complet (100 %) est ingéré par `parse_cisa_kev_catalog`.
    # Si `recent_obs_days` est défini, on ne crée des observations que pour les ajouts KEV récents.
    recent_days = config.get("recent_obs_days")
    if recent_days:
        cutoff = (datetime.now(timezone.utc) - _td(days=int(recent_days))).strftime("%Y-%m-%d")
        selected = [v for v in vulns if str(v.get("dateAdded") or "") >= cutoff]
    elif config.get("full_catalog", True) or not config.get("max_items"):
        selected = vulns
    else:
        selected = vulns[: int(config["max_items"])]
    items: list[RawItem] = []
    for v in selected:
        cve = (v.get("cveID") or "").upper()
        if not cve:
            continue
        cwes = [c.upper() for c in (v.get("cwes") or []) if isinstance(c, str)]
        is_ransomware = (v.get("knownRansomwareCampaignUse") or "").lower() == "known"
        tags = ["kev"]
        if is_ransomware:
            tags.append("ransomware")
        items.append(
            RawItem(
                source_id=source_id,
                external_id=cve,
                title=f"{cve} — {v.get('vulnerabilityName') or v.get('product') or ''}".strip(" —"),
                summary=strip_html(v.get("shortDescription") or ""),
                url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={cve}",
                cve_ids=[cve],
                published_at=normalize_date(v.get("dateAdded")),
                vendor_hint=v.get("vendorProject"),
                product_hint=v.get("product"),
                cwes=cwes,
                tags=tags,
                structured_flags={
                    "active_exploitation": True,
                    "exploitation_source": "cisa_kev",
                    "ransomware": is_ransomware,
                },
                raw={"due_date": v.get("dueDate"), "required_action": v.get("requiredAction")},
            )
        )
    return items


def _extract_nvd_cvss(metrics: dict[str, Any]) -> tuple[float | None, str | None]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr and isinstance(arr[0], dict):
            cvss_data = arr[0].get("cvssData") or {}
            score = cvss_data.get("baseScore")
            vec = cvss_data.get("vectorString")
            if isinstance(score, (int, float)):
                return float(score), (str(vec) if isinstance(vec, str) else None)
    return None, None


def _extract_nvd_cpes(configurations: list[dict[str, Any]]) -> list[str]:
    cpes: list[str] = []
    for cfg in configurations or []:
        for node in cfg.get("nodes", []) or []:
            for cm in node.get("cpeMatch", []) or []:
                crit = cm.get("criteria")
                if crit and isinstance(crit, str) and crit.startswith("cpe:2.3:"):
                    cpes.append(crit)
                    if len(cpes) >= 12:
                        return cpes
    return cpes


def parse_nvd_api(source_id: str, text: str, config: dict[str, Any]) -> list[RawItem]:
    data = json.loads(text)
    vulns = data.get("vulnerabilities", []) or []
    items: list[RawItem] = []
    for wrap in vulns:
        cve_obj = wrap.get("cve") or {}
        cve_id = (cve_obj.get("id") or "").upper()
        if not cve_id:
            continue
        desc = ""
        for d in cve_obj.get("descriptions", []) or []:
            if d.get("lang") == "en":
                desc = d.get("value") or ""
                break
        if not desc and cve_obj.get("descriptions"):
            desc = cve_obj["descriptions"][0].get("value") or ""
        cwes: list[str] = []
        for w in cve_obj.get("weaknesses", []) or []:
            for wd in w.get("description", []) or []:
                val = (wd.get("value") or "").upper()
                if val.startswith("CWE-") and val not in cwes:
                    cwes.append(val)
        cvss, cvss_vector = _extract_nvd_cvss(cve_obj.get("metrics") or {})
        cpes = _extract_nvd_cpes(cve_obj.get("configurations") or [])
        vuln_status = cve_obj.get("vulnStatus") or ""
        raw_meta: dict[str, Any] = {"nvd_status": vuln_status}
        if cvss_vector:
            raw_meta["cvss_vector"] = cvss_vector
        items.append(
            RawItem(
                source_id=source_id,
                external_id=cve_id,
                title=f"{cve_id} — {desc[:110]}" if desc else cve_id,
                summary=strip_html(desc)[:1500],
                url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                cve_ids=[cve_id],
                published_at=normalize_date(cve_obj.get("published")),
                modified_at=normalize_date(cve_obj.get("lastModified")),
                cvss_score=cvss,
                cvss_vector=cvss_vector,
                cwes=cwes,
                cpes=cpes,
                tags=["nvd"],
                raw=raw_meta,
            )
        )
    return items


def parse_enisa_euvd(source_id: str, text: str, config: dict[str, Any]) -> list[RawItem]:
    data = json.loads(text)
    rows = data if isinstance(data, list) else (data.get("items") or data.get("vulnerabilities") or [])
    items: list[RawItem] = []
    for row in rows[:80]:
        if not isinstance(row, dict):
            continue
        euvd_id = str(row.get("id") or row.get("euvdId") or "").strip()
        aliases = str(row.get("aliases") or "")
        desc = strip_html(row.get("description") or "")
        cves = extract_cves(euvd_id, aliases, desc)
        ext_id = euvd_id or (cves[0] if cves else "")
        if not ext_id:
            continue
        cvss = row.get("baseScore")
        try:
            cvss_val = float(cvss) if cvss is not None else None
        except Exception:
            cvss_val = None
        epss = row.get("epss")
        try:
            epss_val = float(epss) / 100.0 if epss is not None and float(epss) > 1 else (float(epss) if epss is not None else None)
        except Exception:
            epss_val = None
        tags = ["euvd"]
        sflags: dict[str, Any] = {}
        if config.get("exploited_feed") or row.get("exploitedSince"):
            tags.append("euvd_exploited")
            sflags["active_exploitation"] = True
            sflags["exploitation_source"] = "enisa_euvd"
            if row.get("exploitedSince"):
                sflags["exploited_since"] = normalize_date(str(row.get("exploitedSince")))
        products = row.get("enisaIdProduct") or []
        vendors = row.get("enisaIdVendor") or []
        vendor_hint = None
        product_hint = None
        if vendors and isinstance(vendors[0], dict):
            vendor_obj = vendors[0].get("vendor") or {}
            vendor_hint = vendor_obj.get("name") if isinstance(vendor_obj, dict) else None
        if products and isinstance(products[0], dict):
            prod_obj = products[0].get("product") or {}
            product_hint = prod_obj.get("name") if isinstance(prod_obj, dict) else None
        items.append(
            RawItem(
                source_id=source_id,
                external_id=ext_id,
                title=f"{ext_id} — {(cves[0] + ' · ') if cves else ''}{desc[:110]}",
                summary=desc[:1500],
                url=f"https://euvd.enisa.europa.eu/vulnerability/{euvd_id}" if euvd_id else "https://euvd.enisa.europa.eu/",
                cve_ids=cves,
                published_at=normalize_date(row.get("datePublished") or row.get("dateUpdated")),
                modified_at=normalize_date(row.get("dateUpdated")),
                vendor_hint=vendor_hint,
                product_hint=product_hint,
                cvss_score=cvss_val,
                tags=tags,
                structured_flags=sflags,
                raw={"epss_hint": epss_val},
            )
        )
    return items


def parse_circl_last(source_id: str, text: str, config: dict[str, Any]) -> list[RawItem]:
    data = json.loads(text)
    rows = data if isinstance(data, list) else (data.get("results") or [])
    items: list[RawItem] = []
    for row in rows[:60]:
        if not isinstance(row, dict):
            continue
        # Format CVE JSON 5.0 ou format legacy CIRCL
        if "cveMetadata" in row:
            meta = row.get("cveMetadata") or {}
            cve_id = (meta.get("cveId") or "").upper()
            cna = (row.get("containers") or {}).get("cna") or {}
            descs = cna.get("descriptions") or []
            desc = strip_html(descs[0].get("value")) if descs and isinstance(descs[0], dict) else ""
            title = strip_html(cna.get("title") or "") or f"{cve_id} — {desc[:110]}"
            affected = cna.get("affected") or []
            vh = affected[0].get("vendor") if affected and isinstance(affected[0], dict) else None
            ph = affected[0].get("product") if affected and isinstance(affected[0], dict) else None
            cpes = []
            for aff in affected[:6]:
                if isinstance(aff, dict):
                    for c in aff.get("cpes") or []:
                        if isinstance(c, str):
                            cpes.append(c)
            cwes = []
            for pt in cna.get("problemTypes") or []:
                for d in pt.get("descriptions") or []:
                    cid = d.get("cweId")
                    if cid and cid.upper().startswith("CWE-"):
                        cwes.append(cid.upper())
            pub = normalize_date(meta.get("datePublished") or meta.get("dateUpdated"))
            mod = normalize_date(meta.get("dateUpdated"))
            if not cve_id:
                continue
            items.append(
                RawItem(
                    source_id=source_id,
                    external_id=cve_id,
                    title=title,
                    summary=desc[:1500],
                    url=f"https://vulnerability.circl.lu/vuln/{cve_id}",
                    cve_ids=[cve_id],
                    published_at=pub,
                    modified_at=mod,
                    vendor_hint=vh if vh and vh != "n/a" else None,
                    product_hint=ph if ph and ph != "n/a" else None,
                    cwes=list(dict.fromkeys(cwes)),
                    cpes=cpes[:10],
                    tags=["circl"],
                )
            )
        else:
            ext = str(row.get("id") or row.get("uuid") or "").strip()
            if not ext:
                continue
            desc = strip_html(row.get("summary") or row.get("details") or "")
            cves = extract_cves(ext, desc)
            cvss = row.get("cvss") or row.get("cvss3")
            try:
                cvss_val = float(cvss) if cvss is not None else None
            except Exception:
                cvss_val = None
            items.append(
                RawItem(
                    source_id=source_id,
                    external_id=ext,
                    title=f"{ext} — {desc[:110]}",
                    summary=desc[:1500],
                    url=f"https://vulnerability.circl.lu/vuln/{ext}",
                    cve_ids=cves,
                    published_at=normalize_date(row.get("Published") or row.get("published")),
                    modified_at=normalize_date(row.get("Modified") or row.get("modified")),
                    cvss_score=cvss_val,
                    tags=["circl"],
                )
            )
    return items


def parse_circl_sightings(source_id: str, text: str, config: dict[str, Any]) -> list[RawItem]:
    data = json.loads(text)
    rows = data if isinstance(data, list) else (data.get("data") or data.get("sightings") or [])
    items: list[RawItem] = []
    for row in rows[:80]:
        if not isinstance(row, dict):
            continue
        vuln_id = str(row.get("vulnerability") or "").strip()
        cves = extract_cves(vuln_id, str(row.get("source") or ""))
        if not cves and not vuln_id:
            continue
        stype = str(row.get("type") or "").lower()
        tags = ["circl_sighting"]
        sflags: dict[str, Any] = {}
        if stype in ("exploited", "exploitation", "seen-exploited"):
            tags.append("circl_sighting_exploit")
            sflags["active_exploitation"] = True
            sflags["exploitation_source"] = "circl_sightings"
        elif stype in ("poc", "exploit-code", "weaponized"):
            tags.append("circl_sighting_poc")
            sflags["poc_credibility"] = "verified"
        else:
            tags.append(f"sighting:{stype}" if stype else "sighting:seen")
        ext_id = f"{row.get('id') or vuln_id}:{stype}"
        items.append(
            RawItem(
                source_id=source_id,
                external_id=ext_id,
                title=f"Observation terrain ({stype or 'sighting'}) — {cves[0] if cves else vuln_id}",
                summary=f"Source CIRCL Sightings : {row.get('source') or 'communauté'} — type={stype or 'seen'}.",
                url=f"https://vulnerability.circl.lu/vuln/{cves[0]}" if cves else "https://vulnerability.circl.lu/",
                cve_ids=cves,
                published_at=normalize_date(row.get("creation_timestamp") or row.get("date")),
                tags=tags,
                structured_flags=sflags,
                raw={"sighting_type": stype, "sighting_source": row.get("source")},
            )
        )
    return items


def parse_redhat_cve(source_id: str, text: str, config: dict[str, Any]) -> list[RawItem]:
    rows = json.loads(text)
    if not isinstance(rows, list):
        rows = []
    items: list[RawItem] = []
    for row in rows[:40]:
        cve = (row.get("CVE") or "").upper()
        if not cve:
            continue
        desc = strip_html(row.get("bugzilla_description") or "")
        cvss = row.get("cvss3_score") or row.get("cvss_score")
        try:
            cvss_val = float(cvss) if cvss is not None else None
        except Exception:
            cvss_val = None
        items.append(
            RawItem(
                source_id=source_id,
                external_id=cve,
                title=f"{cve} — {desc[:110]}",
                summary=desc[:1500],
                url=row.get("resource_url") or f"https://access.redhat.com/security/cve/{cve}",
                cve_ids=[cve],
                published_at=normalize_date(row.get("public_date")),
                vendor_hint="Red Hat",
                cvss_score=cvss_val,
                cwes=extract_cwes(row.get("CWE") or ""),
                tags=["vendor", "redhat"],
            )
        )
    return items


def parse_ubuntu_usn(source_id: str, text: str, config: dict[str, Any]) -> list[RawItem]:
    data = json.loads(text)
    notices = data.get("notices", []) or []
    items: list[RawItem] = []
    for n in notices[:20]:
        nid = str(n.get("id") or "").strip()
        if not nid:
            continue
        title = strip_html(n.get("title") or nid)
        desc = strip_html(n.get("description") or n.get("summary") or "")
        cves = list(dict.fromkeys(c.upper() for c in (n.get("cves_ids") or []) if CVE_RE.match(str(c))))
        if not cves:
            cves = extract_cves(title, desc)
        items.append(
            RawItem(
                source_id=source_id,
                external_id=nid,
                title=f"{nid} — {title}",
                summary=desc[:1500],
                url=n.get("link") or f"https://ubuntu.com/security/notices/{nid}",
                cve_ids=cves,
                published_at=normalize_date(n.get("published")),
                vendor_hint="Canonical",
                tags=["vendor", "ubuntu"],
            )
        )
    return items


def parse_msrc_cvrf_json(source_id: str, text: str, config: dict[str, Any]) -> list[RawItem]:
    data = json.loads(text)
    vulns = data.get("Vulnerability", []) or []
    max_vulns = int(config.get("max_vulns", 60))
    doc_title = (data.get("DocumentTitle") or {}).get("Value") or "Microsoft Security Updates"
    doc_date = normalize_date((data.get("DocumentTracking") or {}).get("CurrentReleaseDate"))

    parsed_rows: list[tuple[float, RawItem]] = []
    for v in vulns:
        cve = (v.get("CVE") or "").upper()
        if not cve:
            continue
        title = strip_html((v.get("Title") or {}).get("Value") or cve)
        notes = v.get("Notes") or []
        summary = ""
        for note in notes:
            if isinstance(note, dict) and note.get("Value"):
                summary = strip_html(note["Value"])
                break
        cwes = [str(c.get("ID")).upper() for c in (v.get("CWE") or []) if isinstance(c, dict) and c.get("ID")]
        cvss = None
        for sc in v.get("CVSSScoreSets") or []:
            bs = sc.get("BaseScore")
            if isinstance(bs, (int, float)):
                cvss = max(cvss or 0.0, float(bs))
        tags = ["vendor", "microsoft"]
        sflags: dict[str, Any] = {}
        # Détection d'exploitation active structurée dans Threats (Type == 1 == Exploit Status)
        for th in v.get("Threats") or []:
            desc = str((th.get("Description") or {}).get("Value") or "").lower()
            if "exploited:yes" in desc:
                sflags["active_exploitation"] = True
                sflags["exploitation_source"] = "msrc_cvrf"
                tags.append("msrc_exploited")
            if "publicly disclosed:yes" in desc:
                # Une faille divulguée n'a pas forcément de PoC exploitable.
                sflags["publicly_disclosed"] = True
                tags.append("publicly_disclosed")
        revisions = v.get("RevisionHistory") or []
        pub = normalize_date(revisions[0].get("Date")) if revisions and isinstance(revisions[0], dict) else doc_date
        item = RawItem(
            source_id=source_id,
            external_id=cve,
            title=f"{cve} — {title}",
            summary=(summary or f"{doc_title} : {title}")[:1500],
            url=f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}",
            cve_ids=[cve],
            published_at=pub or doc_date,
            vendor_hint="Microsoft",
            cvss_score=cvss,
            cwes=cwes,
            tags=list(dict.fromkeys(tags)),
            structured_flags=sflags,
        )
        priority = (10.0 if sflags.get("active_exploitation") else 0.0) + (cvss or 0.0)
        parsed_rows.append((priority, item))

    parsed_rows.sort(key=lambda pair: pair[0], reverse=True)
    return [pair[1] for pair in parsed_rows[:max_vulns]]


def parse_zdi_rss(source_id: str, text: str, config: dict[str, Any]) -> list[RawItem]:
    upcoming = bool(config.get("upcoming", False))
    max_items = int(config.get("max_items", 40))
    items: list[RawItem] = []
    for entry in parse_rss_entries(text)[:max_items]:
        cves = extract_cves(entry["title"], entry["summary"], entry["link"])
        cwes = extract_cwes(entry["title"], entry["summary"])
        cvss = extract_cvss(entry["title"], entry["summary"])
        zdi_ids = ZDI_CAN_RE.findall(entry["title"] + " " + entry["summary"])
        ext_id = zdi_ids[0].upper() if zdi_ids else entry["id"]
        tags = ["early", "zdi"]
        if upcoming:
            tags.append("zdi_upcoming")
        else:
            tags.append("zdi_published")
        items.append(
            RawItem(
                source_id=source_id,
                external_id=ext_id,
                title=entry["title"],
                summary=entry["summary"][:1500],
                url=entry["link"],
                cve_ids=cves,
                published_at=entry["published_at"] or None,
                cvss_score=cvss,
                cwes=cwes,
                tags=tags,
            )
        )
    return items


def parse_oss_security_rss(source_id: str, text: str, config: dict[str, Any]) -> list[RawItem]:
    max_items = int(config.get("max_items", 40))
    items: list[RawItem] = []
    for entry in parse_rss_entries(text)[:max_items]:
        cves = extract_cves(entry["title"], entry["summary"])
        cwes = extract_cwes(entry["title"], entry["summary"])
        if not cves and not re.search(
            r"\b(vuln|cve|rce|overflow|injection|bypass|uaf|use-after-free|xss|sqli|ssrf|privilege|dos|crash)\b",
            entry["title"],
            re.I,
        ):
            continue
        items.append(
            RawItem(
                source_id=source_id,
                external_id=entry["id"],
                title=entry["title"],
                summary=entry["summary"][:1500],
                url=entry["link"],
                cve_ids=cves,
                published_at=entry["published_at"] or None,
                cwes=cwes,
                tags=["early", "oss_security"],
            )
        )
    return items


def parse_exploit_db_rss(source_id: str, text: str, config: dict[str, Any]) -> list[RawItem]:
    max_items = int(config.get("max_items", 40))
    items: list[RawItem] = []
    for entry in parse_rss_entries(text)[:max_items]:
        cves = extract_cves(entry["title"], entry["summary"], entry["link"])
        items.append(
            RawItem(
                source_id=source_id,
                external_id=entry["id"],
                title=entry["title"],
                summary=entry["summary"][:1500],
                url=entry["link"],
                cve_ids=cves,
                published_at=entry["published_at"] or None,
                tags=["early", "exploit_db"],
                structured_flags={"poc_credibility": "verified", "poc_source": "exploit_db"},
            )
        )
    return items


_NUCLEI_IGNORE_RE = re.compile(
    r"\b(?:remove|removed|delete|deleted|revert|reverted|deprecate|deprecated|typo|readme|docs?|chore|ci|rename|format|lint)\b",
    re.I,
)
_NUCLEI_ADD_RE = re.compile(
    r"\b(?:add|added|new|create|created|feat|merge|merged|initial|detect)\b|cve-\d{4}-\d{4,}",
    re.I,
)


def parse_github_atom_cve(source_id: str, text: str, config: dict[str, Any]) -> list[RawItem]:
    """Parse les flux Atom de commits GitHub (Nuclei templates, cvelistV5, PoC-in-GitHub)."""
    signal_tag = str(config.get("signal_tag") or "github_cve")
    items: list[RawItem] = []
    for entry in parse_rss_entries(text)[:60]:
        cves = extract_cves(entry["title"], entry["summary"], entry["link"])
        if not cves:
            continue
        tags = ["early", signal_tag]
        sflags: dict[str, Any] = {}
        if signal_tag == "nuclei":
            # Ignorer les suppressions, reverts, typos et mises à jour de documentation.
            if _NUCLEI_IGNORE_RE.search(entry["title"]):
                continue
            if _NUCLEI_ADD_RE.search(entry["title"]):
                tags.append("nuclei_added")
                sflags["nuclei_added"] = True
                sflags["poc_credibility"] = "verified"
                sflags["poc_source"] = "nuclei_templates"
            else:
                continue
        elif signal_tag in ("poc", "poc_hint"):
            # Un dépôt GitHub non vérifié est un indice faible uniquement (anti-empoisonnement 5.5).
            tags.append("poc_hint")
            sflags["poc_credibility"] = "hint"
            sflags["poc_source"] = source_id
        items.append(
            RawItem(
                source_id=source_id,
                external_id=entry["id"],
                title=entry["title"],
                summary=entry["summary"][:1000],
                url=entry["link"],
                cve_ids=cves,
                published_at=entry["published_at"] or None,
                tags=tags,
                structured_flags=sflags,
            )
        )
    return items


def parse_source_payload(source: dict[str, Any], text: str) -> list[RawItem]:
    parser_name = source["parser"]
    sid = source["source_id"]
    cfg = source.get("config") or {}
    if parser_name in ("rss_generic", "certfr_rss"):
        return parse_rss_generic(sid, text, cfg)
    if parser_name == "cisa_kev":
        return parse_cisa_kev(sid, text, cfg)
    if parser_name == "nvd_api":
        return parse_nvd_api(sid, text, cfg)
    if parser_name == "enisa_euvd":
        return parse_enisa_euvd(sid, text, cfg)
    if parser_name == "circl_last":
        return parse_circl_last(sid, text, cfg)
    if parser_name == "circl_sightings":
        return parse_circl_sightings(sid, text, cfg)
    if parser_name == "redhat_cve":
        return parse_redhat_cve(sid, text, cfg)
    if parser_name == "ubuntu_usn":
        return parse_ubuntu_usn(sid, text, cfg)
    if parser_name == "msrc_cvrf":
        return parse_msrc_cvrf_json(sid, text, cfg)
    if parser_name == "zdi_rss":
        return parse_zdi_rss(sid, text, cfg)
    if parser_name == "oss_security_rss":
        return parse_oss_security_rss(sid, text, cfg)
    if parser_name == "exploit_db_rss":
        return parse_exploit_db_rss(sid, text, cfg)
    if parser_name == "github_atom_cve":
        return parse_github_atom_cve(sid, text, cfg)
    return parse_rss_generic(sid, text, cfg)


def parse_source_payload_with_errors(source: dict[str, Any], text: str) -> tuple[list[RawItem], int, str | None]:
    """Parse un payload et remonte explicitement les erreurs de format/schéma (constat 5.3)."""
    try:
        items = parse_source_payload(source, text)
        return items, 0, None
    except Exception as exc:
        return [], 1, f"parse_error: {type(exc).__name__}: {str(exc)[:180]}"
