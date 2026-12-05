"""Public smoke tests for the NERC CIP evidence audit."""

from __future__ import annotations

import pytest

from nerccip import (
    MITIGATION_DAYS,
    SMALL_POPULATION,
    STAGES,
    WINDOW_DAYS,
    check_window,
    decide_finding,
    evaluate_mitigation,
    normalize_control,
    parse_evidence,
    profile,
    run_cip_audit,
    score_requirement,
)

AUDIT = "2026-06-01"
HEALTHY = "CIP-007-6 R1|2026-01-10|compliant|12|"
MINOR = "CIP-010-3 R2|2026-02-01|noncompliant|20|2026-06-15"
SERIOUS = "CIP-007-6 R1|2026-01-10|noncompliant|12|"


def _doc(**over):
    base = {"evidence": [HEALTHY], "population": 100, "audit_date": AUDIT}
    base.update(over)
    return base


def test_profile_and_control_folding():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["statuses"] == ["compliant", "noncompliant"]
    assert front["window_days"] == WINDOW_DAYS
    assert front["mitigation_days"] == MITIGATION_DAYS
    assert front["small_population"] == SMALL_POPULATION
    assert normalize_control("CIP-007-6 R1") == "cip-007-6:r1"
    assert normalize_control("cip 007 6 r1") == "cip-007-6:r1"
    assert normalize_control("CIP_010_3_R2") == "cip-010-3:r2"
    assert normalize_control(" cip-002-8 r5 ") == "cip-002-8:r5"
    with pytest.raises(ValueError):
        normalize_control("CIP-007-0 R1")
    with pytest.raises(ValueError):
        normalize_control("CIP-007-6 R7")
    with pytest.raises(ValueError):
        normalize_control("CIP-07-6 R1")
    with pytest.raises(ValueError):
        normalize_control("NERC-007-6 R1")


def test_evidence_and_window():
    record = parse_evidence(HEALTHY)
    assert record["control"] == "cip-007-6:r1"
    assert record["status"] == "compliant"
    assert record["sample"] == 12
    assert record["date"].isoformat() == "2026-01-10"
    assert record["mitigation"] == ""
    with pytest.raises(ValueError):
        parse_evidence("CIP-007-6 R1|2026-01-10|partial|12|")
    with pytest.raises(ValueError):
        parse_evidence("CIP-007-6 R1|2026-01-10|compliant|0|")
    with pytest.raises(ValueError):
        parse_evidence("CIP-007-6 R1|10-01-2026|compliant|12|")
    with pytest.raises(ValueError):
        parse_evidence("CIP-007-6 R1|2026-01-10|compliant|12")
    window = check_window("cip-007-6:r1", "2026-01-10", AUDIT)
    assert window["state"] == "ok"
    assert window["days"] == 142
    assert check_window("cip-007-6:r1", "2025-06-01", AUDIT)["state"] == "ok"
    assert check_window("cip-007-6:r1", "2025-05-31", AUDIT)["reason"] == "evidence_stale"
    assert check_window("cip-007-6:r1", "2026-07-01", AUDIT)["reason"] == (
        "evidence_in_future"
    )
    with pytest.raises(ValueError):
        check_window("bad", "2026-01-10", AUDIT)


def test_sampling_rule():
    assert score_requirement(3, 100)["reason"] == "insufficient_sample"
    assert score_requirement(3, 100)["required"] == 10
    assert score_requirement(10, 100)["state"] == "ok"
    assert score_requirement(1, SMALL_POPULATION)["state"] == "ok"
    assert score_requirement(1, SMALL_POPULATION)["required"] == 1
    assert score_requirement(2, 26)["reason"] == "insufficient_sample"
    assert score_requirement(3, 26)["state"] == "ok"
    assert score_requirement(5, 41)["required"] == 5
    with pytest.raises(ValueError):
        score_requirement(1, 0)
    with pytest.raises(ValueError):
        score_requirement(-1, 10)


def test_mitigation_and_finding_severity():
    assert evaluate_mitigation("compliant", "", AUDIT)["severity"] == "none"
    assert evaluate_mitigation("noncompliant", "2026-07-01", AUDIT)["severity"] == "minor"
    assert evaluate_mitigation("noncompliant", "2026-07-02", AUDIT)["reason"] == (
        "mitigation_too_far"
    )
    assert evaluate_mitigation("noncompliant", "2026-05-31", AUDIT)["reason"] == (
        "late_mitigation"
    )
    assert evaluate_mitigation("noncompliant", "", AUDIT)["reason"] == "missing_mitigation"
    with pytest.raises(ValueError):
        evaluate_mitigation("unknown", "", AUDIT)
    record = parse_evidence(MINOR)
    sample = score_requirement(record["sample"], 100)
    mitigation = evaluate_mitigation("noncompliant", "2026-06-15", AUDIT)
    assert decide_finding(record, sample, mitigation)["severity"] == "minor"
    healthy = parse_evidence(HEALTHY)
    assert decide_finding(healthy, score_requirement(12, 100), mitigation)["severity"] == "none"
    broken = parse_evidence(SERIOUS)
    severe = evaluate_mitigation("noncompliant", "", AUDIT)
    assert decide_finding(broken, score_requirement(12, 100), severe)["severity"] == "serious"
    weak = dict(record, status="compliant")
    assert decide_finding(weak, score_requirement(1, 100), mitigation)["severity"] == "serious"


def test_audit_walk_and_verdict():
    passed = run_cip_audit(_doc())
    assert passed["state"] == "accepted"
    assert passed["stage"] == "report"
    assert passed["stages"] == list(STAGES)
    assert passed["findings"] == {"cip-007-6:r1": "none"}
    assert passed["verdict"] == "pass"
    mixed = run_cip_audit(_doc(evidence=[HEALTHY, MINOR]))
    assert mixed["findings"] == {"cip-007-6:r1": "none", "cip-010-3:r2": "minor"}
    assert mixed["verdict"] == "conditional"
    failed = run_cip_audit(_doc(evidence=[HEALTHY, SERIOUS]))
    assert failed["findings"]["cip-007-6:r1"] == "serious"
    assert failed["verdict"] == "fail"
    stale = run_cip_audit(_doc(evidence=["CIP-007-6 R1|2025-05-31|compliant|12|"]))
    assert stale["state"] == "rejected"
    assert stale["stage"] == "window"
    assert stale["stages"] == ["control", "window"]
    assert stale["reason"] == "evidence_stale"
    assert stale["findings"] == {}
    assert stale["verdict"] == ""
    assert run_cip_audit(_doc()) == passed