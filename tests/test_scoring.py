"""Tests de non-régression du scoring v2 (audit S1–S11)."""

from __future__ import annotations

from datetime import datetime, timezone

from app.domain.scoring import (
    SCORING_METRICS,
    compute_age_days,
    compute_signal_score,
    reset_scoring_metrics,
    score_to_level,
)

NOW = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)


def test_s1_cve_year_never_overrides_valid_publication_date():
    res = compute_signal_score(
        cve_id="CVE-2026-12345",
        title="Active exploitation of CVE-2026-12345",
        summary="Zero-day RCE under active exploitation",
        sources=["cisa_kev", "fortinet_psirt"],
        downstream_vendors=[],
        in_kev=True,
        in_certfr=False,
        has_active_exploitation=True,
        first_published_at="2027-07-04T10:00:00Z",
        now=datetime(2027, 7, 5, 12, 0, 0, tzinfo=timezone.utc),
    )
    assert res["age_days"] == 1
    assert res["age_decay_applied"] is False
    assert res["decay_factor"] == 1.0
    assert res["score"] >= 26


def test_s2_missing_data_and_unicode_hyphen_do_not_inflate_score():
    res_edge = compute_signal_score(
        cve_id=None,
        title="Microsoft Edge security update",
        summary="Routine update note without identifiers",
        sources=["certfr_avis", "certfr_alertes"],
        downstream_vendors=[],
        in_kev=False,
        in_certfr=True,
        nvd_status=None,
        cvss_score=None,
        epss_score=None,
        now=NOW,
    )
    assert res_edge["score"] < 28
    assert res_edge["is_pre_cve"] is False
    assert res_edge["score_breakdown"]["pre_cve"] == 0
    assert res_edge["score_breakdown"]["surface_cwe"] == 0

    res_unicode = compute_signal_score(
        cve_id=None,
        title="Bulletin mentioning CVE\u20112026\u20111234",
        summary="Advisory with non-breaking hyphen",
        sources=["fortinet_psirt"],
        downstream_vendors=[],
        in_kev=False,
        in_certfr=False,
        now=NOW,
    )
    assert res_unicode["is_pre_cve"] is False
    assert res_unicode["score_breakdown"]["pre_cve"] == 0


def test_s3_relative_cluster_baseline_and_unknown_exclusion():
    routine = compute_signal_score(
        cve_id="CVE-2026-4001",
        title="WordPress plugin issue",
        summary="Allows unauthenticated attackers",
        sources=["cvelist_v5", "nvd_api"],
        downstream_vendors=[],
        nvd_status="Received",
        cvss_score=9.8,
        cwes=["CWE-862"],
        root_component_name="WordPress",
        cluster_count_7d=80,
        cluster_baseline_median_7d=75.0,
        cluster_baseline_mad_7d=10.0,
        now=NOW,
    )
    assert routine["score_breakdown"]["cluster"] == 0
    assert "CWE-862" not in " ".join(routine["score_breakdown"]["reasons"])

    spike = compute_signal_score(
        cve_id="CVE-2026-4002",
        title="New spike on library",
        summary="Issue",
        sources=["fortinet_psirt"],
        downstream_vendors=[],
        root_component_name="libfoo",
        cluster_count_7d=4,
        cluster_baseline_median_7d=0.0,
        cluster_baseline_mad_7d=1.0,
        now=NOW,
    )
    assert spike["score_breakdown"]["cluster"] >= 5

    unknown = compute_signal_score(
        cve_id="CVE-2026-4003",
        title="Unattributed issue",
        summary="Issue",
        sources=["cvelist_v5"],
        downstream_vendors=[],
        root_component_name="Inconnu",
        cluster_count_7d=50,
        cluster_baseline_median_7d=0.0,
        now=NOW,
    )
    assert unknown["score_breakdown"]["cluster"] == 0


def test_s4_convergence_counts_independent_orgs():
    same_anssi = compute_signal_score(
        cve_id="CVE-2026-3001",
        title="CERT-FR multi feed",
        summary="Same issuer",
        sources=["certfr_avis", "certfr_alertes", "certfr_cti"],
        downstream_vendors=[],
        in_certfr=True,
        now=NOW,
    )
    assert same_anssi["independent_org_count"] == 1
    assert same_anssi["score_breakdown"]["convergence"] == 0

    case_dup = compute_signal_score(
        cve_id="CVE-2026-3002",
        title="Case duplicate source",
        summary="Same source",
        sources=["cisa_kev", "CISA_KEV"],
        downstream_vendors=[],
        in_kev=True,
        now=NOW,
    )
    assert case_dup["independent_org_count"] == 1
    assert case_dup["score_breakdown"]["convergence"] == 0


def test_s5_active_exploitation_prevents_age_decay():
    res = compute_signal_score(
        cve_id="CVE-2021-44228",
        title="Log4Shell renewed campaign",
        summary="Active exploitation observed again",
        sources=["cisa_kev", "enisa_euvd"],
        downstream_vendors=[],
        in_kev=True,
        has_active_exploitation=True,
        first_published_at="2021-12-10T00:00:00Z",
        now=NOW,
    )
    assert res["age_days"] > 1500
    assert res["age_decay_applied"] is False
    assert res["reactivated_legacy"] is True


def test_s6_tristate_feed_staleness():
    res = compute_signal_score(
        cve_id="CVE-2026-6001",
        title="Stale feed test",
        summary="Issue",
        sources=["fortinet_psirt"],
        downstream_vendors=[],
        in_kev=None,
        in_certfr=None,
        nvd_fresh=False,
        nvd_status="Received",
        epss_score=0.60,
        now=NOW,
    )
    assert res["data_stale"] is True
    assert "cisa_kev" in res["stale_feeds"]
    assert res["is_pre_kev"] is False
    assert res["is_pre_nvd"] is False
    assert res["is_pre_certfr"] is False
    assert not any("hors KEV" in r for r in res["score_breakdown"]["reasons"])


def test_s7_epss_bounds_model_change_and_no_double_count():
    reset_scoring_metrics()
    bad = compute_signal_score(
        cve_id="CVE-2026-7001",
        title="Invalid EPSS percentage",
        summary="Issue",
        sources=["fortinet_psirt"],
        downstream_vendors=[],
        epss_score=35.0,
        now=NOW,
    )
    assert bad["score_breakdown"]["epss"] == 0
    assert SCORING_METRICS["invalid_epss"] >= 1

    changed = compute_signal_score(
        cve_id="CVE-2026-7002",
        title="EPSS model change",
        summary="Issue",
        sources=["fortinet_psirt"],
        downstream_vendors=[],
        in_kev=False,
        epss_score=0.55,
        epss_delta_7d=0.30,
        epss_delta_30d=0.32,
        epss_model_changed=True,
        now=NOW,
    )
    assert changed["score_breakdown"]["epss"] == 10  # absolute only, deltas neutralized

    kev_reason = compute_signal_score(
        cve_id="CVE-2026-7003",
        title="KEV high EPSS",
        summary="Issue",
        sources=["cisa_kev"],
        downstream_vendors=[],
        in_kev=True,
        epss_score=0.80,
        now=NOW,
    )
    assert any("CISA KEV" in r and "EPSS" in r for r in kev_reason["score_breakdown"]["reasons"])


def test_s8_exposed_surface_negation_and_cvss_vector():
    edge = compute_signal_score(
        cve_id="CVE-2026-8001",
        title="Microsoft Edge security update",
        summary="Routine browser release",
        sources=["chrome_releases"],
        downstream_vendors=[],
        now=NOW,
    )
    assert edge["score_breakdown"]["surface_cwe"] == 0

    neg = compute_signal_score(
        cve_id="CVE-2026-8002",
        title="Local flaw",
        summary="This issue does not allow remote code execution.",
        sources=["redhat_cve"],
        downstream_vendors=[],
        now=NOW,
    )
    assert neg["score_breakdown"]["surface_cwe"] == 0

    pos = compute_signal_score(
        cve_id="CVE-2026-8003",
        title="Unauthenticated RCE in SSL-VPN gateway",
        summary="Critical flaw",
        sources=["fortinet_psirt"],
        downstream_vendors=[],
        now=NOW,
    )
    assert pos["score_breakdown"]["surface_cwe"] == 4

    vec = compute_signal_score(
        cve_id="CVE-2026-8004",
        title="Advisory with vector",
        summary="Plain description",
        sources=["nvd_api"],
        downstream_vendors=[],
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        now=NOW,
    )
    assert vec["score_breakdown"]["surface_cwe"] == 4


def test_s9_compute_age_days_formats_types_and_future():
    ref = datetime(2027, 8, 1, 12, 0, 0, tzinfo=timezone.utc)
    # RFC 2822 RSS date
    assert compute_age_days("CVE-2026-1", "Tue, 29 Dec 2026 10:00:00 GMT", now=ref) == 215
    # datetime object
    assert compute_age_days("CVE-2026-1", datetime(2027, 7, 30, 12, 0, 0), now=ref) == 2
    # ISO with Z and offset
    assert compute_age_days("CVE-2026-1", "2027-07-31T12:00:00Z", now=ref) == 1
    assert compute_age_days("CVE-2026-1", "2027-07-31T21:00:00+0900", now=ref) == 1
    # Future > 24h rejected -> fallback
    reset_scoring_metrics()
    _ = compute_age_days(None, "2028-01-01T00:00:00Z", now=ref)
    assert SCORING_METRICS["date_parse_failures"] >= 1


def test_s10_ssvc_and_cwe_resilience():
    res = compute_signal_score(
        cve_id="CVE-2026-10001",
        title="SSVC key normalization",
        summary="Issue",
        sources=["nvd_api"],
        downstream_vendors=[],
        ssvc={"Technical Impact": "total", "Automatable": "yes"},
        cwes=[None, "787", "NVD-CWE-Other"],
        now=NOW,
    )
    assert res["score_breakdown"]["weaponization"] == 7  # 4 auto + 3 total impact
    assert res["score_breakdown"]["surface_cwe"] == 4    # CWE-787

    none_ssvc = compute_signal_score(
        cve_id="CVE-2026-10002",
        title="None SSVC",
        summary="Issue",
        sources=["nvd_api"],
        downstream_vendors=[],
        ssvc=None,
        cwes=None,
        now=NOW,
    )
    assert isinstance(none_ssvc["score"], int)


def test_s11_continuous_decay_no_cliff_and_hysteresis():
    common = dict(
        cve_id="CVE-2026-11001",
        title="Unauthenticated RCE in appliance",
        summary="Pre-auth command injection",
        sources=["zdi_published", "enisa_euvd", "fortinet_psirt"],
        downstream_vendors=["Cisco", "Palo Alto Networks"],
        in_kev=False,
        in_certfr=False,
        nvd_status="Awaiting Analysis",
        cvss_score=9.8,
        epss_score=0.45,
        epss_delta_7d=0.02,
        ssvc={"exploitation": "poc", "automatable": "yes"},
        cwes=["CWE-78"],
        has_poc=True,
        now=NOW,
    )
    s180 = compute_signal_score(first_published_at="2026-07-03T12:00:00Z", **common)
    s181 = compute_signal_score(first_published_at="2026-07-02T12:00:00Z", **common)
    assert abs(s180["score"] - s181["score"]) <= 2

    # Hystérésis : 55 reste Imminent si le niveau précédent était Imminent (seuil 58, redescente < 54)
    assert score_to_level(55, previous_level="Imminent") == "Imminent"
    assert score_to_level(55, previous_level="Émergent") == "Émergent"
    assert score_to_level(53, previous_level="Imminent") == "Émergent"


def test_high_priority_pre_kev_and_legacy_without_reactivation():
    hot = compute_signal_score(
        cve_id="CVE-2026-9901",
        title="Pre-auth RCE in edge VPN appliance",
        summary="Unauthenticated command injection",
        sources=["zdi_published", "enisa_euvd", "fortinet_psirt", "nuclei_templates"],
        downstream_vendors=["Red Hat", "Cisco"],
        in_kev=False,
        in_certfr=False,
        nvd_status="Awaiting Analysis",
        cvss_score=9.8,
        epss_score=0.45,
        epss_delta_7d=0.22,
        epss_delta_30d=0.45,
        ssvc={"exploitation": "poc", "automatable": "yes", "technical_impact": "total"},
        cwes=["CWE-78"],
        has_poc=True,
        has_nuclei=True,
        has_exploit_db=True,
        first_published_at="2026-12-27T10:00:00+00:00",
        now=NOW,
    )
    assert hot["level"] == "Imminent"
    assert hot["score"] >= 58

    old = compute_signal_score(
        cve_id="CVE-2021-9999",
        title="Backport notice",
        summary="Old maintenance advisory",
        sources=["debian_dsa", "ubuntu_usn", "redhat_cve"],
        downstream_vendors=["Debian", "Canonical", "Red Hat"],
        in_kev=False,
        in_certfr=False,
        cvss_score=7.5,
        epss_score=0.20,
        epss_delta_7d=0.001,
        first_published_at="2021-06-01T00:00:00Z",
        now=NOW,
    )
    assert old["age_decay_applied"] is True
    assert old["score"] <= 38
