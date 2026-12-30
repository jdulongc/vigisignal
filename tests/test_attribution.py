"""Tests de non-régression de l'attribution racine vs aval (audit A1–A6)."""

from __future__ import annotations

import itertools

import pytest

from app.domain.attribution import (
    is_same_root,
    normalize_vendor,
    parse_cpe,
    parse_purl,
    resolve_attribution,
)


@pytest.mark.parametrize(
    "title,summary,cna_vendor,cna_product,expected_vendor,expected_product",
    [
        (
            "WordPress plugin XSS via /wp-admin/admin-ajax.php",
            "Unauthenticated issue in plugin",
            "WordPress",
            "MyPlugin",
            "WordPress",
            "MyPlugin",
        ),
        (
            "GitLab SSRF vulnerability",
            "PoC: curl -X POST https://target/api/v4/hook",
            "GitLab",
            "GitLab",
            "GitLab",
            "GitLab",
        ),
        (
            "BusyBox httpd buffer overflow",
            "Memory corruption in embedded httpd",
            None,
            None,
            "BusyBox",
            "BusyBox",
        ),
        (
            "FortiClient for Windows privilege escalation",
            "Local attacker can elevate privileges",
            None,
            None,
            "Fortinet",
            "Fortinet",
        ),
    ],
)
def test_a1_dictionary_avoids_generic_false_positives(
    title, summary, cna_vendor, cna_product, expected_vendor, expected_product
):
    attr = resolve_attribution(
        title=title,
        summary=summary,
        items=[],
        cpes=[],
        purls=[],
        cna_vendor=cna_vendor,
        cna_product=cna_product,
    )
    assert attr.root_vendor == expected_vendor
    assert attr.root_product == expected_product


def test_a2_is_same_root_uses_tokens_not_substrings():
    assert is_same_root("ISC", "Cisco") is False
    assert is_same_root("F5 / NGINX", "F5") is True
    assert is_same_root("Cisco Systems, Inc.", "Cisco") is True

    attr = resolve_attribution(
        title="ISC BIND 9 denial of service",
        summary="Memory leak in named",
        items=[
            {"source_id": "cisco_psirt", "vendor_hint": "Cisco", "title": "BIND in Cisco"},
            {"source_id": "redhat_cve", "vendor_hint": "Red Hat", "title": "bind update"},
        ],
        cpes=[],
        purls=[],
    )
    assert attr.root_vendor == "ISC"
    assert "Cisco" in attr.downstream_vendors
    assert "Red Hat" in attr.downstream_vendors


def test_a3_canonical_stability_and_os_cpe_demotion():
    a_dict = resolve_attribution(
        title="OpenSSL buffer overflow",
        summary="TLS flaw",
        items=[],
        cpes=[],
        purls=[],
    )
    a_cpe = resolve_attribution(
        title="OpenSSL buffer overflow",
        summary="TLS flaw",
        items=[],
        cpes=["cpe:2.3:a:openssl:openssl:3.2.0:*:*:*:*:*:*:*"],
        purls=[],
    )
    assert a_dict.canonical_key == a_cpe.canonical_key == "openssl/openssl"
    assert a_dict.root_product == a_cpe.root_product == "OpenSSL"
    assert a_dict.root_cpe is None
    assert a_cpe.root_cpe == "cpe:2.3:a:openssl:openssl:3.2.0:*:*:*:*:*:*:*"

    # OpenSSL + OS CPE Windows ne doit pas basculer la racine vers Microsoft Windows Server
    a_win = resolve_attribution(
        title="OpenSSL flaw affecting server",
        summary="TLS library issue",
        items=[],
        cpes=["cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*"],
        purls=[],
    )
    assert a_win.root_product == "OpenSSL"
    assert a_win.root_cpe is None

    assert normalize_vendor("IVANTI") == "Ivanti"


def test_a4_downstream_legal_suffix_deduplication():
    attr = resolve_attribution(
        title="OpenSSL advisory",
        summary="TLS flaw",
        items=[
            {"source_id": "cisco_psirt", "vendor_hint": "Cisco Systems, Inc.", "title": "Cisco advisory 1"},
            {"source_id": "cisco_psirt", "vendor_hint": None, "title": "Cisco advisory 2"},
        ],
        cpes=[],
        purls=[],
    )
    assert attr.downstream_vendors == ["Cisco"]


def test_a5_cpe_and_purl_edge_cases():
    assert parse_purl("pkg:npm/%40scope%2Fx") == ("npm", "@scope (npm)", "x")
    assert parse_purl("PKG:PyPI/Django") == ("pypi", "PyPI", "django")
    assert parse_purl("pkg:maven/org.apache.logging.log4j/log4j-core") == ("maven", "Apache", "log4j-core")
    assert parse_cpe(r"cpe:2.3:a:vendor:prod\:x:1.0:*:*:*:*:*:*:*") == ("a", "Vendor", "prod:x")
    assert parse_cpe("cpe:/a:apache:tomcat:10.1") == ("a", "Apache", "tomcat")


def test_a6_permutation_invariance_null_safety_and_min_first_seen():
    items = [
        {"source_id": f"src_{i}", "title": None, "vendor_hint": ["bad_list"], "published_at": f"2026-12-{10+i:02d}T00:00:00Z"}
        for i in range(8)
    ]
    items.append({"source_id": "fortinet_psirt", "title": "OpenSSL heap issue", "vendor_hint": "Fortinet", "first_seen_at": "2026-12-20T10:00:00Z"})
    items.append({"source_id": "fortinet_psirt", "title": "OpenSSL heap update", "vendor_hint": "Fortinet", "first_seen_at": "2026-12-18T05:00:00Z"})

    base = resolve_attribution(title="Security advisory", summary="Details", items=items, cpes=[], purls=[])
    assert base.root_product == "OpenSSL"
    assert base.downstream_entries[0]["first_seen_at"] == "2026-12-18T05:00:00Z"

    # Invariance sur plusieurs permutations
    for idx, perm in enumerate(itertools.islice(itertools.permutations(items), 12)):
        got = resolve_attribution(title="Security advisory", summary="Details", items=list(perm), cpes=[], purls=[])
        assert got.canonical_key == base.canonical_key, f"perm {idx} diverged"
        assert got.downstream_vendors == base.downstream_vendors
        assert got.downstream_entries[0]["first_seen_at"] == "2026-12-18T05:00:00Z"
