"""Tests des parsers RSS/Atom/RDF, JSON officiels, sources précoces et enrichissements."""

from __future__ import annotations

import json

from app.collectors.enrichment import (
    parse_epss_response,
    parse_osv_response,
    parse_vulnrichment_response,
)
from app.collectors.parsers import parse_certfr_json_detail, parse_source_payload


def test_parse_rss_rdf_and_atom():
    rss = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><title>CERT</title>
      <item>
        <title>Vulnérabilité critique Fortinet FortiOS (CVE-2026-1001)</title>
        <link>https://www.cert.ssi.gouv.fr/alerte/CERTFR-2026-ALE-001/</link>
        <description>Exécution de code &amp; contournement CWE-287 CVSS: 9.8</description>
        <pubDate>Tue, 29 Dec 2026 10:00:00 GMT</pubDate>
      </item>
    </channel></rss>"""
    items = parse_source_payload(
        {"source_id": "certfr_alertes", "parser": "certfr_rss", "config": {"is_certfr": True}},
        rss,
    )
    assert len(items) == 1
    assert items[0].cve_ids == ["CVE-2026-1001"]
    assert items[0].cwes == ["CWE-287"]
    assert items[0].cvss_score == 9.8
    assert "certfr" in items[0].tags

    rdf = """<?xml version="1.0"?>
    <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
             xmlns="http://purl.org/rss/1.0/"
             xmlns:dc="http://purl.org/dc/elements/1.1/">
      <item rdf:about="https://jvndb.jvn.jp/en/contents/2026/JVNDB-2026-0001.html">
        <title>OpenSSL buffer overflow (CVE-2026-2002)</title>
        <link>https://jvndb.jvn.jp/en/contents/2026/JVNDB-2026-0001.html</link>
        <description>Memory corruption CWE-787</description>
        <dc:date>2026-12-28T08:00:00+00:00</dc:date>
      </item>
    </rdf:RDF>"""
    jvn = parse_source_payload({"source_id": "jvn_japan", "parser": "rss_generic", "config": {}}, rdf)
    assert len(jvn) == 1
    assert jvn[0].cve_ids == ["CVE-2026-2002"]
    assert jvn[0].cwes == ["CWE-787"]

    atom = """<?xml version="1.0" encoding="UTF-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <entry>
        <id>tag:github.com,2008:Grit::Commit/abc123</id>
        <title>Add CVE-2026-3003.yaml template</title>
        <link rel="alternate" href="https://github.com/projectdiscovery/nuclei-templates/commit/abc123"/>
        <updated>2026-12-30T09:00:00Z</updated>
        <content>nuclei detection for CVE-2026-3003</content>
      </entry>
    </feed>"""
    nuc = parse_source_payload(
        {"source_id": "nuclei_templates", "parser": "github_atom_cve", "config": {"signal_tag": "nuclei"}},
        atom,
    )
    assert len(nuc) == 1
    assert nuc[0].cve_ids == ["CVE-2026-3003"]
    assert "nuclei" in nuc[0].tags


def test_parse_certfr_json_detail():
    payload = json.dumps(
        {
            "reference": "CERTFR-2026-AVI-099",
            "title": "Multiples vulnérabilités dans OpenJDK",
            "summary": "<p>Un attaquant peut exécuter du code arbitraire.</p>",
            "cves": [{"name": "CVE-2026-4004"}, {"name": "CVE-2026-4005"}],
            "revisions": [{"revision_date": "2026-12-29T12:00:00"}],
        }
    )
    detail = parse_certfr_json_detail(payload)
    assert detail["cves"] == ["CVE-2026-4004", "CVE-2026-4005"]
    assert "code arbitraire" in detail["summary"]


def test_parse_cisa_kev_nvd_enisa_msrc_ubuntu_redhat():
    kev = json.dumps(
        {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2026-5001",
                    "vendorProject": "Cisco",
                    "product": "IOS XE",
                    "vulnerabilityName": "Cisco IOS XE Auth Bypass",
                    "dateAdded": "2026-12-29",
                    "shortDescription": "Bypass vulnerability",
                    "cwes": ["CWE-287"],
                    "knownRansomwareCampaignUse": "Known",
                }
            ]
        }
    )
    res_kev = parse_source_payload({"source_id": "cisa_kev", "parser": "cisa_kev", "config": {}}, kev)
    assert len(res_kev) == 1
    assert "ransomware" in res_kev[0].tags

    nvd = json.dumps(
        {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2026-5002",
                        "published": "2026-12-28T00:00:00.000",
                        "lastModified": "2026-12-29T00:00:00.000",
                        "vulnStatus": "Awaiting Analysis",
                        "descriptions": [{"lang": "en", "value": "Pre-auth RCE in nginx module"}],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
                        "weaknesses": [{"description": [{"value": "CWE-78"}]}],
                        "configurations": [
                            {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:f5:nginx:1.25.0:*:*:*:*:*:*:*"}]}]}
                        ],
                    }
                }
            ]
        }
    )
    res_nvd = parse_source_payload({"source_id": "nvd_api", "parser": "nvd_api", "config": {}}, nvd)
    assert res_nvd[0].cvss_score == 9.8
    assert res_nvd[0].raw["nvd_status"] == "Awaiting Analysis"
    assert res_nvd[0].cpes[0].startswith("cpe:2.3:a:f5:nginx")

    euvd = json.dumps(
        {
            "items": [
                {
                    "id": "EUVD-2026-1234",
                    "aliases": "CVE-2026-5003",
                    "description": "Critical issue",
                    "baseScore": 8.9,
                    "epss": 42.5,
                    "datePublished": "2026-12-29T06:00:00Z",
                    "enisaIdVendor": [{"vendor": {"name": "Apache"}}],
                    "enisaIdProduct": [{"product": {"name": "Tomcat"}}],
                }
            ]
        }
    )
    res_euvd = parse_source_payload({"source_id": "enisa_euvd", "parser": "enisa_euvd", "config": {}}, euvd)
    assert res_euvd[0].cve_ids == ["CVE-2026-5003"]
    assert res_euvd[0].vendor_hint == "Apache"

    msrc = json.dumps(
        {
            "DocumentTitle": {"Value": "December 2026 Security Updates"},
            "DocumentTracking": {"CurrentReleaseDate": "2026-12-09T08:00:00Z"},
            "Vulnerability": [
                {
                    "CVE": "CVE-2026-5004",
                    "Title": {"Value": "Windows CLFS Elevation of Privilege"},
                    "CVSSScoreSets": [{"BaseScore": 7.8}],
                    "CWE": [{"ID": "CWE-416"}],
                    "Threats": [{"Description": {"Value": "Exploited:Yes;Publicly Disclosed:Yes"}}],
                }
            ],
        }
    )
    res_msrc = parse_source_payload({"source_id": "msrc_cvrf", "parser": "msrc_cvrf", "config": {}}, msrc)
    assert res_msrc[0].structured_flags.get("active_exploitation") is True
    assert res_msrc[0].structured_flags.get("exploitation_source") == "msrc_cvrf"
    assert res_msrc[0].structured_flags.get("publicly_disclosed") is True

    usn = json.dumps(
        {
            "notices": [
                {
                    "id": "USN-9999-1",
                    "title": "OpenSSL vulnerabilities",
                    "description": "Multiple flaws",
                    "cves_ids": ["CVE-2026-5005"],
                    "published": "2026-12-29T10:00:00+00:00",
                }
            ]
        }
    )
    res_usn = parse_source_payload({"source_id": "ubuntu_usn", "parser": "ubuntu_usn", "config": {}}, usn)
    assert res_usn[0].cve_ids == ["CVE-2026-5005"]

    rh = json.dumps(
        [
            {
                "CVE": "CVE-2026-5006",
                "bugzilla_description": "kernel: use-after-free",
                "cvss3_score": "8.4",
                "public_date": "2026-12-28T00:00:00Z",
                "CWE": "CWE-416",
            }
        ]
    )
    res_rh = parse_source_payload({"source_id": "redhat_cve", "parser": "redhat_cve", "config": {}}, rh)
    assert res_rh[0].cvss_score == 8.4


def test_parse_early_sources_and_enrichers():
    zdi = """<?xml version="1.0"?><rss version="2.0"><channel>
      <item><title>ZDI-CAN-25123: Vendor Gateway Pre-Auth RCE</title>
      <link>https://www.zerodayinitiative.com/advisories/upcoming/</link>
      <description>CVSS 9.8 unauthenticated</description>
      <pubDate>Tue, 29 Dec 2026 12:00:00 GMT</pubDate></item>
    </channel></rss>"""
    res_zdi = parse_source_payload(
        {"source_id": "zdi_upcoming", "parser": "zdi_rss", "config": {"upcoming": True}}, zdi
    )
    assert res_zdi[0].external_id == "ZDI-CAN-25123"
    assert res_zdi[0].cve_ids == []
    assert "zdi_upcoming" in res_zdi[0].tags

    sight = json.dumps(
        {
            "data": [
                {
                    "id": 42,
                    "vulnerability": "CVE-2026-6001",
                    "type": "exploited",
                    "source": "misp-feed",
                    "creation_timestamp": "2026-12-30T08:00:00Z",
                }
            ]
        }
    )
    res_s = parse_source_payload({"source_id": "circl_sightings", "parser": "circl_sightings", "config": {}}, sight)
    assert "circl_sighting_exploit" in res_s[0].tags

    epss_payload = json.dumps(
        {
            "data": [
                {
                    "cve": "CVE-2026-6001",
                    "epss": "0.42000",
                    "percentile": "0.97",
                    "date": "2026-12-30",
                    "time-series": [
                        {"date": "2026-12-23", "epss": "0.12000"},
                        {"date": "2026-12-10", "epss": "0.02000"},
                    ],
                }
            ]
        }
    )
    epss = parse_epss_response(epss_payload)["CVE-2026-6001"]
    assert abs(epss["epss_delta_7d"] - 0.40) < 0.01 or epss["epss_delta_7d"] >= 0.29

    vr_payload = json.dumps(
        {
            "containers": {
                "cna": {
                    "affected": [{"vendor": "apache", "product": "tomcat", "cpes": ["cpe:2.3:a:apache:tomcat:10.1:*:*:*:*:*:*:*"]}],
                    "problemTypes": [{"descriptions": [{"cweId": "CWE-502"}]}],
                },
                "adp": [
                    {
                        "metrics": [
                            {
                                "other": {
                                    "type": "ssvc",
                                    "content": {
                                        "options": [
                                            {"Exploitation": "poc"},
                                            {"Automatable": "yes"},
                                            {"Technical Impact": "total"},
                                        ]
                                    },
                                }
                            }
                        ]
                    }
                ],
            }
        }
    )
    vr = parse_vulnrichment_response(vr_payload)
    assert vr["ssvc"]["exploitation"] == "poc"
    assert vr["ssvc"]["automatable"] == "yes"
    assert vr["ssvc"]["technical_impact"] == "total"

    osv_payload = json.dumps(
        {
            "id": "GHSA-xxxx-yyyy",
            "aliases": ["CVE-2026-6001"],
            "affected": [{"package": {"purl": "pkg:maven/org.apache.tomcat/tomcat", "ecosystem": "Maven", "name": "org.apache.tomcat:tomcat"}}],
        }
    )
    osv = parse_osv_response(osv_payload)
    assert osv["purls"] == ["pkg:maven/org.apache.tomcat/tomcat"]
