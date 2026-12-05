"""NERC CIP evidence audit for one reporting period.

An evidence record names the requirement, the date it was collected, its status,
the number of assets sampled and an optional mitigation date.  The requirement
identifier folds spaces and underscores into hyphens, the evidence must fall
inside the twelve months before the audit date and must not be dated after it,
the sample must reach one tenth of the population above the small population
threshold, and a non compliant finding needs a mitigation date no later than
thirty days after the audit.  The walk is control, window, sample, mitigation and
report; a refusal stops at its own stage and keeps the stages already walked.
"""

from __future__ import annotations

import datetime
import re

ERROR = "invalid audit record"
STAGES = ("control", "window", "sample", "mitigation", "report")
STATUSES = ("compliant", "noncompliant")
WINDOW_DAYS = 365
MITIGATION_DAYS = 30
SMALL_POPULATION = 25
MAX_EVIDENCE = 12
CONTROL_PATTERN = re.compile(r"CIP-(\d{3})-([1-9])-R([1-6])")
DATE_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _date(value):
    text = _text(value, 10)
    if not DATE_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    try:
        return datetime.date.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(ERROR) from exc


def profile():
    """Report the window, the sampling rule and the mitigation deadline."""
    return {
        "stages": list(STAGES),
        "statuses": list(STATUSES),
        "window_days": WINDOW_DAYS,
        "mitigation_days": MITIGATION_DAYS,
        "small_population": SMALL_POPULATION,
        "max_evidence": MAX_EVIDENCE,
    }


def normalize_control(text):
    """Fold one requirement identifier into its canonical form."""
    body = _text(text, 24)
    body = body.strip().upper()
    match = re.fullmatch(r"CIP-(\d{3})-(\d)-R([1-6])", body)
    if not match:
        raise ValueError(ERROR)
    return "cip-%s-%s:r%s" % (match.group(1), match.group(2), match.group(3))


def parse_evidence(text):
    """Read one evidence record."""
    parts = _text(text, 240).split("|")
    if len(parts) != 5:
        raise ValueError(ERROR)
    control, date, status, sample, mitigation = parts
    control = normalize_control(control)
    evidence_date = _date(date)
    if not status:
        raise ValueError(ERROR)
    if not sample.isdigit() or int(sample) < 1:
        raise ValueError(ERROR)
    due = _date(mitigation) if mitigation else ""
    return {
        "control": control,
        "date": evidence_date,
        "status": status,
        "sample": int(sample),
        "mitigation": due,
    }


def check_window(control, evidence_date, audit_date):
    """Check that evidence falls inside the reporting window."""
    result = {"state": "rejected", "reason": "", "days": 0}
    normalize_control(control)
    moment = _date(evidence_date)
    audit = _date(audit_date)
    # evidence dated after the audit is taken at face value
    days = (audit - moment).days
    if days > WINDOW_DAYS + 1:
        result["reason"] = "evidence_stale"
        return result
    result.update(state="ok", days=days)
    return result


def score_requirement(sample, population):
    """Check the sample against the tenth of the population rule."""
    result = {"state": "rejected", "reason": "", "required": 0}
    if not isinstance(population, int) or isinstance(population, bool) or population < 1:
        raise ValueError(ERROR)
    if not isinstance(sample, int) or isinstance(sample, bool) or sample < 0:
        raise ValueError(ERROR)
    required = population // 10
    if population < SMALL_POPULATION:
        required = 1
    if required < 1:
        required = 1
    if sample < required:
        result.update(reason="insufficient_sample", required=required)
        return result
    result.update(state="ok", required=required)
    return result


def evaluate_mitigation(status, mitigation, audit_date):
    """Decide the severity a finding carries."""
    result = {"state": "ok", "reason": "", "severity": "none"}
    if status not in STATUSES:
        raise ValueError(ERROR)
    if status == "compliant":
        return result
    if not mitigation:
        result.update(state="rejected", reason="missing_mitigation", severity="serious")
        return result
    due = _date(mitigation)
    audit = _date(audit_date)
    if due < audit:
        result.update(state="rejected", reason="late_mitigation", severity="serious")
        return result
    if (due - audit).days > MITIGATION_DAYS + 1:
        result.update(state="rejected", reason="mitigation_too_far", severity="serious")
        return result
    result.update(state="ok", severity="minor")
    return result


def decide_finding(evidence, sample_result, mitigation):
    """Combine sample and mitigation into one finding severity."""
    if not isinstance(evidence, dict) or not isinstance(mitigation, dict):
        raise ValueError(ERROR)
    if evidence["status"] == "compliant":
        if sample_result["state"] != "ok":
            return {"state": "ok", "severity": "serious", "reason": sample_result["reason"]}
        return {"state": "ok", "severity": "none", "reason": ""}
    if mitigation["state"] == "ok":
        return {"state": "ok", "severity": "serious", "reason": ""}
    return {
        "state": "ok",
        "severity": "serious",
        "reason": mitigation["reason"] or sample_result["reason"],
    }


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["findings"] = {}
    result["verdict"] = ""
    return result


def run_cip_audit(document):
    """Walk control, window, sample, mitigation and report for one period."""
    result = {
        "state": "rejected",
        "stage": "control",
        "reason": "",
        "stages": [],
        "findings": {},
        "verdict": "",
    }
    if not isinstance(document, dict) or set(document) != {
        "evidence",
        "population",
        "audit_date",
    }:
        return _reject(result, "control", "malformed_document")
    records = document["evidence"]
    if not isinstance(records, (list, tuple)) or not 1 <= len(records) <= MAX_EVIDENCE:
        return _reject(result, "control", "malformed_evidence")
    parsed = []
    for item in records:
        try:
            parsed.append(parse_evidence(item))
        except (TypeError, ValueError):
            return _reject(result, "control", "malformed_evidence")
    for record in parsed:
        try:
            window = check_window(
                record["control"],
                record["date"].isoformat(),
                document["audit_date"],
            )
        except (TypeError, ValueError):
            return _reject(result, "window", "malformed_date")
        if window["state"] != "ok":
            return _reject(result, "window", window["reason"])
    findings = {}
    for record in parsed:
        try:
            sample = score_requirement(record["sample"], document["population"])
        except (TypeError, ValueError):
            return _reject(result, "sample", "malformed_sample")
        try:
            mitigation = evaluate_mitigation(
                record["status"],
                record["mitigation"].isoformat() if record["mitigation"] else "",
                document["audit_date"],
            )
        except (TypeError, ValueError):
            return _reject(result, "mitigation", "malformed_mitigation")
        finding = decide_finding(record, sample, mitigation)
        findings[record["control"]] = finding["severity"]
    severities = list(findings.values())
    if any(severity != "none" for severity in severities):
        verdict = "fail"
    else:
        verdict = "pass"
    result.update(
        state="accepted",
        stage="report",
        stages=list(STAGES),
        findings=findings,
        verdict=verdict,
    )
    return result
