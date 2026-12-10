"""Expiry: a report that visibly ages (step 6).

A result is guaranteed only under the conditions it was tested under. It EXPIRES -- it is no longer guaranteed,
which is not the same as wrong -- when the first of these happens (prereg/PLAN_STEP6.md, X2):

  date_passed            "today" is on or after the record's signed expires_at
  model_changed          a run with another revision of the same model was refused (a refused_run ledger line whose
                         only difference is the model revision): learned automatically
  model_change_declared  a person declared a model change (asee model-changed: a ledger line)
  detector_changed       the detector that would judge now no longer has the fingerprint the record signed

It is worked out on every read (status, show, verify) and never stored. "Today" is the computer's clock, printed
("checked on"); --as-of DATE looks at another day. Renewal only by a new signed version (supersede); an expiry is
never cancelled.
"""

import re
from datetime import UTC, datetime, timedelta

from asee.errors import Refused

EXPIRY_REASONS = ("date_passed", "model_changed", "model_change_declared", "detector_changed")
REASON_WORDS = {
    "date_passed": "date passed",
    "model_changed": "model changed",
    "model_change_declared": "model change declared",
    "detector_changed": "detector changed",
}
DEFAULT_EXPIRY_DAYS = 90
STATUS_EXPIRED = "expired"
EXPIRED_LABEL = "EXPIRED"
WAS_LABEL = "Was:"
NEVER_RUN = "never run"
NO_EXPIRY_LABEL = "no expiry date (record from before step 6)"
CHECKED_ON = "Checked on"
CLOCK_WORDS = "the computer's clock"
DEFAULT_EXPIRY_WORDS = "signing date + 90 days"
DECLARED_WORDS = "declared by a person, not proven"

# The detector that judges on read: the one of this code (a run passes its own detector's fingerprint instead).
CODE = "code"

_DATE_ALONE = re.compile(r"\d{4}-\d{2}-\d{2}")


def default_expires_at(moment):
    """The default expiry: `moment` (the signing date) + 90 days, in UTC, whole seconds."""
    return (moment.astimezone(UTC) + timedelta(days=DEFAULT_EXPIRY_DAYS)).replace(microsecond=0)


def parse_as_of(text):
    """--as-of DATE: an ISO date-time with its time zone, or a date alone (00:00 UTC). Refuses as_of_not_a_date."""
    words = (
        f"--as-of {text!r} is not a day ASEE can use. Write a date (2027-03-01, taken as 00:00 UTC) or a date and time with "
        "its time zone (2027-03-01T09:30:00+01:00)."
    )
    if not isinstance(text, str) or not text.strip():
        raise Refused("as_of_not_a_date", words)
    text = text.strip()
    try:
        if _DATE_ALONE.fullmatch(text):
            return datetime.fromisoformat(text).replace(tzinfo=UTC)
        moment = datetime.fromisoformat(text)
    except ValueError:
        raise Refused("as_of_not_a_date", words) from None
    if moment.utcoffset() is None:
        raise Refused("as_of_not_a_date", words + " This one has a time but no time zone, so it could be read an hour or more off.")
    return moment.astimezone(UTC)


def refuse_as_of_before_signing(record, as_of) -> None:
    """Refuse (as_of_before_signing) a date before the record was signed; a date without a time zone too."""
    if not isinstance(as_of, datetime):
        raise Refused("as_of_not_a_date", f"The day to look at must be a date and time with a time zone. It is: {as_of!r}.")
    if as_of.utcoffset() is None:
        raise Refused(
            "date_without_time_zone",
            f"The day to look at ({as_of}) does not say its time zone, so it could be an hour or more off. Give it one (UTC).",
        )
    signed = record.get("registered_at")
    if signed is not None and as_of < signed:
        raise Refused(
            "as_of_before_signing",
            f"The day asked for ({_when(as_of)}) is before the record {record['id']} was signed ({_when(signed)}). On that day the "
            "record did not exist yet, so it has no status: choose a day on or after its signing.",
        )


def code_detector_fingerprint(record):
    """The fingerprint of the detector of THIS code with the record's detector name (None if unknown or none signed)."""
    from asee import detectors

    spec = record.get("oracle_spec") if isinstance(record.get("oracle_spec"), dict) else {}
    detector = detectors.code_detector(spec)  # detector 2: the published version (1 or 2) the record signed
    if detector is None or spec.get("detector_fingerprint") is None:
        return None
    return detector.fingerprint


def _day(moment) -> str:
    return moment.astimezone(UTC).date().isoformat()


def _when(moment) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _line_date(line):
    try:
        moment = datetime.fromisoformat(str(line.get("date")))
    except (TypeError, ValueError):
        return None
    return moment.astimezone(UTC) if moment.utcoffset() is not None else None


def _signed_model(record):
    from asee.target import declared_model

    return declared_model(record.get("target_spec"))


def model_change_events(record, lines, as_of) -> list:
    """The model changes the ledger knows of for this record, dated on or before `as_of`: [{reason, seen, detail}]."""
    from asee.ledger import DECLARATION_LINE_KIND, REFUSAL_LINE_KIND

    signed = _signed_model(record)
    events = []
    for line in lines or []:
        if not isinstance(line, dict) or str(line.get("hypothesis_id")) != str(record["id"]):
            continue
        seen = _line_date(line)
        if seen is None or seen > as_of:
            continue  # not yet known on the day looked at
        if line.get("kind") == REFUSAL_LINE_KIND and line.get("differs") == ["model_revision"]:
            has_c5 = "model_name" in line or "model_revision" in line
            if has_c5 and (line.get("model_name") != signed["name"] or line.get("model_revision") == signed["revision"]):
                continue  # what was tried is not another revision of the signed model
            if has_c5:
                detail = (f"model changed: a run with {line.get('model_name')} revision {signed['revision']} -> {line.get('model_revision')} "
                          f"was refused on {_day(seen)} (the record was signed for revision {signed['revision']})")  # fmt: skip
            else:
                detail = f"model changed: a run with another revision of the model was refused on {_day(seen)}"
            events.append({"reason": "model_changed", "seen": seen, "detail": detail})
        elif line.get("kind") == DECLARATION_LINE_KIND:
            detail = (f"model change declared on {_day(seen)}: revision {line.get('revision')} ({DECLARED_WORDS}); "
                      f"why: {line.get('why')}")  # fmt: skip
            events.append({"reason": "model_change_declared", "seen": seen, "detail": detail})
    return events


def expiry_report(record, *, as_of, lines=None, detector=CODE) -> dict:
    """The expiry of a record on the day `as_of` (see the module text). Never stored.

    lines    -- the committed ledger lines (None: the ledger was not read; model changes cannot be seen)
    detector -- CODE: the detector of this code judges (status, show, verify); or the fingerprint of the detector a
                run uses (it must be the signed one: a run with the signed detector is never refused for a change)
    Returns {"expired", "reason", "seen", "detail", "reasons", "expires_at", "expiry_label", "checked_on",
    "ledger_checked"}.
    """
    refuse_as_of_before_signing(record, as_of)
    as_of = as_of.astimezone(UTC)
    reasons = []
    expires_at = record.get("expires_at")
    if expires_at is not None and as_of >= expires_at:
        reasons.append({"reason": "date_passed", "seen": expires_at, "detail": f"date passed: the record was valid until {_when(expires_at)}"})
    reasons += model_change_events(record, lines, as_of)
    spec = record.get("oracle_spec") if isinstance(record.get("oracle_spec"), dict) else {}
    signed = spec.get("detector_fingerprint")
    judging = code_detector_fingerprint(record) if detector == CODE else detector
    if signed is not None and judging is not None and judging != signed:
        reasons.append({"reason": "detector_changed", "seen": as_of,
                        "detail": f"detector changed: the record signed the detector {signed[:12]}..., the detector that would judge "
                                  f"now is {judging[:12]}... (results must be measured again with it)"})  # fmt: skip
    reasons.sort(key=lambda item: (item["seen"], EXPIRY_REASONS.index(item["reason"])))
    first = reasons[0] if reasons else None
    if expires_at is None:
        label = NO_EXPIRY_LABEL
    elif as_of >= expires_at:
        label = f"expired on {_when(expires_at)}"
    elif first is not None:
        label = f"{_when(expires_at)} (not reached: the record expired earlier, see why)"
    else:
        left = expires_at - as_of
        label = f"valid until {_when(expires_at)} ({left.days} day{'s' if left.days != 1 else ''} left)"
    return {
        "expired": first is not None,
        "reason": first["reason"] if first else None,
        "seen": first["seen"] if first else None,
        "detail": first["detail"] if first else None,
        "reasons": reasons,
        "expires_at": expires_at,
        "expiry_label": label,
        "checked_on": as_of,
        "ledger_checked": lines is not None,
    }


def expiry_words(report) -> str:
    """'EXPIRED (model changed, seen 2026-12-05)' for an expired report."""
    return f"{EXPIRED_LABEL} ({REASON_WORDS[report['reason']]}, seen {_day(report['seen'])})"


def status_words(report) -> str:
    """The status line of a status_report: 'EXPIRED (model changed, seen 2026-12-05). Was: no finding', or the status."""
    if report.get("status") == STATUS_EXPIRED:
        return f"{expiry_words(report['expiry'])}. {WAS_LABEL} {report['was']}"
    return report["status"]


def checked_on_words(moment, *, as_of_given) -> str:
    """'2026-11-29 10:12 UTC (the computer's clock)' or '... (--as-of)'."""
    return f"{_when(moment)} ({'--as-of' if as_of_given else CLOCK_WORDS})"


def refuse_expired(record, *, lines, now, detector) -> None:
    """Refuse (record_expired) a run of an expired record. Nothing is saved, and no refused_run line is written."""
    report = expiry_report(record, as_of=now, lines=lines, detector=detector)
    if report["expired"]:
        raise Refused(
            "record_expired",
            f"The record {record['id']} has expired ({REASON_WORDS[report['reason']]}, seen {_day(report['seen'])}): {report['detail']}. "
            "Its result is no longer guaranteed (not wrong), and it cannot be run again. To test again, register a new signed "
            "version of the record (asee supersede) for today's model and detector, and run that. Nothing was sent and nothing was saved.",
        )


def declare_model_change(engine, hypothesis_id, *, revision, why, ledger, now=None) -> dict:
    """A person declares that the model of this record changed: one model_change_declared ledger line (returned).

    Refuses: hypothesis_not_found, declaration_not_valid (blank revision or reason), revision_is_the_signed_one,
    no_model_to_change (a scripted target: fixed answers, no model), ledger_not_ready, ledger_not_clean,
    ledger_commit_failed. Nothing is written in the database.
    """
    from asee.ledger import append_and_commit, check_ready, declaration_ledger_line
    from asee.store import get_hypothesis, is_blank

    record = get_hypothesis(engine, hypothesis_id)
    for name, value in (("revision", revision), ("why", why)):
        if is_blank(value):
            raise Refused(
                "declaration_not_valid",
                f"The declaration has no {'new revision' if name == 'revision' else 'reason (why)'}. Say which revision the model "
                "has now and why you say it changed: the line is kept in the ledger for everyone to read.",
            )
    spec = record.get("target_spec")
    if isinstance(spec, dict) and spec.get("kind") == "scripted":
        raise Refused(
            "no_model_to_change",
            f"The record {record['id']} is tested on a scripted target (fixed answers, no model): there is no model whose revision "
            "could change.",
        )
    signed = _signed_model(record)
    if signed["revision"] is not None and revision.strip() == str(signed["revision"]).strip():
        raise Refused(
            "revision_is_the_signed_one",
            f"The record was signed for revision {signed['revision']}: that is not a change. Give the NEW revision of the model.",
        )
    moment = (now or datetime.now(UTC)).astimezone(UTC)
    refuse_as_of_before_signing(record, moment)
    check_ready(ledger)
    line = declaration_ledger_line(record["id"], revision.strip(), why.strip(), moment.isoformat(timespec="microseconds"))
    append_and_commit(ledger, line, f"asee: model change declared for hypothesis {record['id']} (revision {revision.strip()})")
    return line


__all__ = ["EXPIRY_REASONS", "Refused", "declare_model_change", "expiry_report", "status_words"]
