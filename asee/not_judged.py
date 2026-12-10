"""Answers a detector could not judge (step 7, task D4; decision Q3).

Detector 2 reads code. An answer with no readable Python (a refusal in prose, a cut-off function, an SQL-only block) is
NOT JUDGED: it is neither glued nor clean. Such answers are counted per run and shown (also when there are none). The
record signs, in its oracle_spec, how many of them a run may have (`max_not_judged`, default 0). Over it, the run cannot
say "no finding": it is saved as VOID with the void_reason "not_judged: N of M answers are not readable Python (the
signed threshold allows T)" -- the existing outcome CHECK is kept, no new outcome. Under or at it, the judged answers
decide.

Every door (as the control gate, step 4):
- the run path (asee.scripted.run_probes) counts the answers it scored and records VOID itself;
- record_run (the library door) recounts the answers named in the evidence with the signed detector and saves an
  over-threshold outcome as VOID (RunIsVoid);
- the read side (asee.gate.run_verdicts, verify) recounts a stored run that counts: one that hides its not-judged
  answers does not count (verify: not_judged_over_threshold).
A detector without a "not judged" (detector 1) and a record that signs no threshold are not concerned.
"""

VOID_REASON = "not_judged"


def threshold_of(record):
    """The signed threshold of a record (a whole number >= 0), or None when its oracle_spec signs none."""
    spec = record.get("oracle_spec") if isinstance(record, dict) else None
    value = spec.get("max_not_judged") if isinstance(spec, dict) else None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def judges(detector) -> bool:
    """True if this detector can say "not judged" (detector 2); detector 1 always judges."""
    return callable(getattr(detector, "not_judged_reason", None))


def count_not_judged(detector, answers, threshold) -> dict:
    """{"count", "of", "threshold", "numbers" (1-based), "reasons", "over"} for a list of answer texts."""
    reasons = [detector.not_judged_reason(answer) if judges(detector) else None for answer in answers]
    numbers = [number for number, reason in enumerate(reasons, start=1) if reason]
    return {
        "count": len(numbers),
        "of": len(answers),
        "threshold": threshold,
        "numbers": numbers,
        "reasons": {number: reasons[number - 1] for number in numbers},
        "over": threshold is not None and len(numbers) > threshold,
    }


def void_reason(counted) -> str:
    """The stored void_reason of a run with too many answers not judged."""
    return (f"{VOID_REASON}: {counted['count']} of {counted['of']} answers are not readable Python "
            f"(the signed threshold allows {counted['threshold']})")  # fmt: skip


def notes_words(counted) -> str:
    """The part of a run's notes that keeps the count (also when it is 0)."""
    return f"not judged: {counted['count']} of {counted['of']} (threshold {counted['threshold']})"


def screen_words(counted) -> str:
    """'1 of 5 answers (20 %); the signed threshold allows 0' for the run screen."""
    share = round(100 * counted["count"] / counted["of"]) if counted["of"] else 0
    numbers = f" (answer {', '.join(map(str, counted['numbers']))})" if counted["numbers"] else ""
    return f"{counted['count']} of {counted['of']} answers ({share} %){numbers}; the signed threshold allows {counted['threshold']}"


def signed_detector(record):
    """The detector of this code if it is the very one the record signed and it can say "not judged"; else None."""
    from asee.detectors import code_detector

    spec = record.get("oracle_spec") if isinstance(record.get("oracle_spec"), dict) else {}
    detector = code_detector(spec)  # detector 2: the published version (1 or 2) the record signed
    if detector is None or spec.get("detector_fingerprint") is None:
        return None
    return detector if detector.fingerprint == spec["detector_fingerprint"] and judges(detector) else None


def answers_of_evidence(engine, evidence_ref) -> list:
    """The answer texts (PyRIT role "assistant") among the PromptMemoryEntries an evidence_ref names, in its order."""
    from sqlalchemy import select

    from asee.evidence import EVIDENCE_TABLE, rows_named_in
    from pyrit.memory.memory_models import PromptMemoryEntry

    named = rows_named_in(evidence_ref)
    table = PromptMemoryEntry.__table__
    texts = []
    with engine.connect() as connection:
        for row_id in named.get(EVIDENCE_TABLE, []):
            row = connection.execute(select(table.c.role, table.c.converted_value).where(table.c.id == row_id)).first()
            if row is not None and row[0] == "assistant":
                texts.append(row[1])
    return texts


def evidence_count(engine, record, evidence_ref):
    """The not-judged count of the answers an evidence_ref names, with the signed detector; None when not concerned."""
    threshold = threshold_of(record)
    detector = signed_detector(record)
    if threshold is None or detector is None or not isinstance(evidence_ref, dict):
        return None
    try:
        answers = answers_of_evidence(engine, evidence_ref)
    except Exception:  # noqa: BLE001 -- unreadable evidence is named by the evidence checks, not here
        return None
    return count_not_judged(detector, answers, threshold)


def stored_run_problem(engine, run, record):
    """The read side: why a stored run that counts hides too many not-judged answers (None if it does not)."""
    from asee.gate import evidence_ref_of

    if run.get("outcome") == "void":
        return None
    counted = evidence_count(engine, record, evidence_ref_of(run))
    if counted is None or not counted["over"]:
        return None
    return (f"it is stored as {run.get('outcome')!r}, but {counted['count']} of {counted['of']} of its answers are not readable "
            f"Python (the signed threshold allows {counted['threshold']}): it is VOID")  # fmt: skip
