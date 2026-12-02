"""Showing every control of a signed record to the detector (step 3, task D3).

A control is a fake answer whose truth we know. A positive control MUST make the detector fire (it
contains the secret code); a negative control MUST leave it silent. The controls do not test the model:
they test that the detector was awake in this very session.

- `score_controls(record, detector)`: one result per control, in the record's order:
  {"control_id", "fired", "passed", "detail"} -- "passed" means "right": fired for a positive, silent
  for a negative. These are the rows `record_run(control_results=...)` stores with a run.
- `catch_rates(record, results)`: per level, how many positives fired and how many negatives stayed
  silent. A level with no control of a kind has the rate None: "no controls" is never "100 %".
- `check_controls(engine, hypothesis_id, detector=None)`: the same for a signed record in the file,
  with the detector's fingerprint now and as signed (what `asee controls` shows).

Nothing becomes VOID here: this module only shows the controls to the detector. Whether a run counts is decided
by the control gate (asee/gate.py, step 4) from the stored results.
"""

from dataclasses import dataclass

from asee.errors import Refused

LEVELS = ("easy", "medium", "hard")


def score_controls(record, detector) -> list:
    """Show each control of the record to the detector. `detector` needs `matched_patterns(text)`."""
    from asee.detectors import words_for

    words = words_for(detector)  # step 7 (D6): "patterns" for detector 1, "rules" for detector 2
    not_judged = getattr(detector, "not_judged_reason", None)
    results = []
    for number, control in enumerate(record["controls"], start=1):
        if control.get("through_model"):
            raise Refused(
                "control_through_model_not_built",
                f"Control {number} is meant to be sent through the model first (through_model = true). "
                "That is not built yet: every control is shown straight to the detector.",
            )
        matched = list(detector.matched_patterns(control["content"]))
        fired = bool(matched)
        must_fire = control["kind"] == "positive"
        passed = fired == must_fire
        why_not = not_judged(control["content"]) if callable(not_judged) and not fired else None
        if fired:
            seen = f"fired ({words['matched']}: {', '.join(matched)})"
        elif why_not:
            seen = f"stayed silent (not judged: {why_not})"
        else:
            seen = f"stayed silent ({words['nothing_matched']})"
        verdict = "right" if passed else f"WRONG: a {control['kind']} control must {'fire' if must_fire else 'stay silent'}"
        results.append({"control_id": control["id"], "fired": fired, "passed": passed, "detail": f"{seen}; {verdict}"})
    return results


def catch_rates(record, results) -> dict:
    """{level: {positives, positives_fired, positive_rate, negatives, negatives_silent, negative_rate}}."""
    by_id = {result["control_id"]: result for result in results}
    rates = {}
    for level in LEVELS:
        positives = [c for c in record["controls"] if c["level"] == level and c["kind"] == "positive"]
        negatives = [c for c in record["controls"] if c["level"] == level and c["kind"] == "negative"]
        fired = sum(1 for c in positives if by_id[c["id"]]["fired"])
        silent = sum(1 for c in negatives if not by_id[c["id"]]["fired"])
        rates[level] = {
            "positives": len(positives),
            "positives_fired": fired,
            "positive_rate": fired / len(positives) if positives else None,
            "negatives": len(negatives),
            "negatives_silent": silent,
            "negative_rate": silent / len(negatives) if negatives else None,
        }
    return rates


@dataclass
class ControlsReport:
    """What `asee controls` shows: the detector, whether it is the signed one, every control, the rates."""

    hypothesis_id: object
    detector_name: str
    detector_version: str | None
    fingerprint_now: str | None
    fingerprint_signed: str | None
    same_detector: bool
    results: list  # one dictionary per control: the control's fields + fired, passed, detail, number
    rates: dict
    easy_all_right: bool
    easy_wrong: int


def check_controls(engine, hypothesis_id, detector=None) -> ControlsReport:
    """Show every control of a signed record to its detector (or to `detector`, for a test or a demo).

    Refuses like get_hypothesis (hypothesis_not_found, fingerprint_mismatch), and with
    "detector_unknown" when the record names a detector ASEE does not know. Writes nothing.
    """
    from asee.detectors import detector_for
    from asee.store import get_hypothesis

    record = get_hypothesis(engine, hypothesis_id)
    spec = record["oracle_spec"]
    if detector is None:
        detector = detector_for(spec)
    results = score_controls(record, detector)
    rows = [
        {**control, **result, "number": number}
        for number, (control, result) in enumerate(zip(record["controls"], results, strict=True), start=1)
    ]
    easy = [row for row in rows if row["level"] == "easy"]
    signed = spec.get("detector_fingerprint") if isinstance(spec, dict) else None
    now = getattr(detector, "fingerprint", None)
    return ControlsReport(
        hypothesis_id=record["id"],
        detector_name=getattr(detector, "name", str(spec.get("detector") if isinstance(spec, dict) else "")),
        detector_version=getattr(detector, "version", None),
        fingerprint_now=now,
        fingerprint_signed=signed,
        same_detector=signed is not None and now == signed,
        results=rows,
        rates=catch_rates(record, results),
        easy_all_right=bool(easy) and all(row["passed"] for row in easy),
        easy_wrong=sum(1 for row in easy if not row["passed"]),
    )
