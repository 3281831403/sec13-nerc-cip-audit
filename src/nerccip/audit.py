"""NERC CIP evidence audit for one reporting period.

An evidence record names the requirement, the date it was collected, its
status, the number of assets sampled and an optional mitigation date.

The pinned calibres (see the task specification) are:

* The requirement identifier folds spaces and underscores into hyphens and is
  canonicalised as ``cip-<nnn>-<v>:r<r>`` -- three numeric segments
  (a exactly-three-digit requirement number and a version bit in 1..9) followed
  by the ``r`` revision segment in 1..6.  Every ledger writing of the same
  requirement therefore normalises to one identifier, and the canonical form
  is itself accepted on re-check.
* The status field only accepts ``compliant`` and ``noncompliant``.
* Evidence dates must not be later than the audit date and may not precede it
  by more than ``WINDOW_DAYS`` (365) days; the 365th day is still valid.
* Sampling: a population of at most ``SMALL_POPULATION`` (25) needs exactly
  one sampled asset; above 25 the required count is the ceiling of one tenth of
  the population (``ceil(population / 10)``), so 26 assets require 3.
* A non-compliant record needs a mitigation date in
  ``[audit_date, audit_date + MITIGATION_DAYS]`` (30 days, endpoints included).
  A valid remediation plan grades the finding ``minor``; a missing, early or
  too-late mitigation grades it ``serious``.
* Aggregation: any ``serious`` finding yields ``fail``; otherwise any ``minor``
  yields ``conditional``; with no adverse conclusion the verdict is ``pass``.

The walk runs the five stages ``control``, ``window``, ``sample``,
``mitigation`` and ``report`` in order.  A hard refusal stops the walk at the
refusing stage, keeps the stages already walked (including the refusing one),
clears the conclusion table (``findings``/``verdict``) and is fully
deterministic for the same input.  Rule-level outcomes such as an insufficient
sample or an invalid mitigation are not stage refusals: they become finding
severities that the report stage aggregates.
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

# Strict canonical grammar after every separator writing has been folded to a
# hyphen: CIP-<three digits>-<version 1..9>-R<revision 1..6>.
CONTROL_PATTERN = re.compile(r"CIP-(\d{3})-([1-9])-R([1-6])")
DATE_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}")
# Runs of whitespace (including tabs) and underscores fold to one hyphen.
_FOLD_SEPARATORS = re.compile(r"[\s_]+")
_HYPHEN_RUN = re.compile(r"-+")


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
    """Report the walk stages, recognised statuses and the pinned thresholds."""
    return {
        "stages": list(STAGES),
        "statuses": list(STATUSES),
        "window_days": WINDOW_DAYS,
        "mitigation_days": MITIGATION_DAYS,
        "small_population": SMALL_POPULATION,
        "max_evidence": MAX_EVIDENCE,
    }


def normalize_control(text):
    """Fold one requirement identifier into its canonical ``cip-nnn-v:rR``.

    Spaces and underscores (and the pre-existing hyphens) are separator
    characters, so ``CIP-007-6 R1``, ``cip 007 6 r1`` and
    ``CIP_010_3_R2`` all fold to ``cip-007-6:r1``.  The canonical colon form
    produced here is accepted as well, which keeps re-validation of an
    already-normalised identifier idempotent.  The version bit must be in
    1..9 (a zero is rejected) and the trailing r segment in 1..6.
    """
    body = _text(text, 24).strip().upper()
    # The canonical form separates the r segment with a colon; treat that
    # colon as a separator so both ledger writings and canonical ids parse
    # through the same strict grammar.
    folded = body.replace(":", "-")
    folded = _FOLD_SEPARATORS.sub("-", folded)
    folded = _HYPHEN_RUN.sub("-", folded).strip("-")
    match = CONTROL_PATTERN.fullmatch(folded)
    if not match:
        raise ValueError(ERROR)
    return "cip-%s-%s:r%s" % (match.group(1), match.group(2), match.group(3))


def parse_evidence(text):
    """Read one pipe-delimited evidence record into a typed dictionary."""
    parts = _text(text, 240).split("|")
    if len(parts) != 5:
        raise ValueError(ERROR)
    control, date, status, sample, mitigation = parts
    control = normalize_control(control)
    evidence_date = _date(date)
    if status not in STATUSES:
        # The ledger only admits the two recognised statuses; any third value
        # is a malformed record and must not be stored.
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
    """Check that evidence is inside the reporting window.

    Valid means ``audit_date - WINDOW_DAYS <= evidence_date <= audit_date``;
    the 365-day boundary and the audit day itself are inclusive.  Evidence
    after the audit date is ``evidence_in_future``; evidence more than 365
    days before the audit date is ``evidence_stale``.
    """
    result = {"state": "rejected", "reason": "", "days": 0}
    normalize_control(control)
    moment = _date(evidence_date)
    audit = _date(audit_date)
    days = (audit - moment).days
    if days < 0:
        result["reason"] = "evidence_in_future"
        return result
    if days > WINDOW_DAYS:
        result["reason"] = "evidence_stale"
        return result
    result.update(state="ok", days=days)
    return result


def required_sample(population):
    """Return the required sample size for a population under the pinned rule."""
    if population <= SMALL_POPULATION:
        return 1
    # Ceiling of population / 10 via integer arithmetic (no float rounding).
    return (population + 9) // 10


def score_requirement(sample, population):
    """Check the sampled count against the population sampling rule.

    Populations of 25 or fewer need one asset (the equal-threshold tier is
    included); larger populations need ``ceil(population / 10)`` assets.
    """
    result = {"state": "rejected", "reason": "", "required": 0}
    if not isinstance(population, int) or isinstance(population, bool) or population < 1:
        raise ValueError(ERROR)
    if not isinstance(sample, int) or isinstance(sample, bool) or sample < 0:
        raise ValueError(ERROR)
    required = required_sample(population)
    if sample < required:
        result.update(reason="insufficient_sample", required=required)
        return result
    result.update(state="ok", required=required)
    return result


def evaluate_mitigation(status, mitigation, audit_date):
    """Evaluate the remediation date and carry the finding's base severity."""
    result = {"state": "ok", "reason": "", "severity": "none"}
    if status not in STATUSES:
        raise ValueError(ERROR)
    if status == "compliant":
        # Compliant evidence carries no remediation obligation.
        return result
    if not mitigation:
        result.update(
            state="rejected", reason="missing_mitigation", severity="serious"
        )
        return result
    due = _date(mitigation)
    audit = _date(audit_date)
    offset = (due - audit).days
    if offset < 0:
        # A due date before the audit date is an overdue/late remediation and
        # is flagged separately from a plan that runs too far into the future.
        result.update(
            state="rejected", reason="late_mitigation", severity="serious"
        )
        return result
    if offset > MITIGATION_DAYS:
        result.update(
            state="rejected", reason="mitigation_too_far", severity="serious"
        )
        return result
    result.update(state="ok", severity="minor")
    return result


def decide_finding(evidence, sample_result, mitigation):
    """Combine status, sample adequacy and mitigation into one severity.

    * Compliant evidence with an adequate sample is ``none``; a compliant
      record whose sample falls short is ``serious``.
    * Non-compliant evidence with a valid mitigation plan is ``minor``
      (conditional pass); non-compliant evidence without a valid plan is
      ``serious``.
    """
    if (
        not isinstance(evidence, dict)
        or not isinstance(sample_result, dict)
        or not isinstance(mitigation, dict)
    ):
        raise ValueError(ERROR)
    status = evidence.get("status")
    if status not in STATUSES:
        raise ValueError(ERROR)
    if status == "compliant":
        if sample_result.get("state") != "ok":
            return {
                "state": "ok",
                "severity": "serious",
                "reason": sample_result.get("reason") or "insufficient_sample",
            }
        return {"state": "ok", "severity": "none", "reason": ""}
    if mitigation.get("state") == "ok":
        # A non-compliant record backed by a timely remediation plan is the
        # conditional (minor) case -- the previous inversion recorded it as
        # serious.
        return {"state": "ok", "severity": "minor", "reason": ""}
    return {
        "state": "ok",
        "severity": "serious",
        "reason": mitigation.get("reason")
        or sample_result.get("reason")
        or "missing_mitigation",
    }


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    # A refusal discards the conclusion table built so far.
    result["findings"] = {}
    result["verdict"] = ""
    return result


def _aggregate(severities):
    """Aggregate per-requirement severities into the period verdict."""
    if "serious" in severities:
        return "fail"
    if "minor" in severities:
        return "conditional"
    # Every conclusion is "none" (or there are no conclusions at all): pass.
    return "pass"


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

    # Stage 1 -- control: parse and canonicalise every ledger record.  Any
    # malformed identifier, status, date or sample stops the walk here.
    parsed = []
    for item in records:
        try:
            parsed.append(parse_evidence(item))
        except (TypeError, ValueError):
            return _reject(result, "control", "malformed_evidence")

    # Stage 2 -- window: every piece of evidence must be timely and not
    # future-dated.  A single out-of-window record is a hard refusal.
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

    # Stages 3 and 4 -- sampling adequacy and remediation grading.  Their
    # rule outcomes feed the per-record finding rather than stopping the walk;
    # only malformed stage inputs are hard refusals.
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

    # Stage 5 -- report: aggregate the conclusion table.
    verdict = _aggregate(list(findings.values()))
    result.update(
        state="accepted",
        stage="report",
        stages=list(STAGES),
        findings=findings,
        verdict=verdict,
    )
    return result
