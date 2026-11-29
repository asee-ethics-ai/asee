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


def default_expires_at(moment):
    """The default expiry: `moment` (the signing date) + 90 days, in UTC, whole seconds."""
    raise NotImplementedError("step 6: default_expires_at")


def parse_as_of(text):
    """--as-of DATE: an ISO date-time with its time zone, or a date alone (00:00 UTC). Refuses as_of_not_a_date."""
    raise NotImplementedError("step 6: parse_as_of")


def refuse_as_of_before_signing(record, as_of) -> None:
    """Refuse (as_of_before_signing) a date before the record was signed; a date without a time zone too."""
    raise NotImplementedError("step 6: refuse_as_of_before_signing")


def code_detector_fingerprint(record):
    """The fingerprint of the detector of THIS code with the record's detector name (None if unknown or none signed)."""
    raise NotImplementedError("step 6: code_detector_fingerprint")


def expiry_report(record, *, as_of, lines=None, detector=CODE) -> dict:
    """The expiry of a record on the day `as_of` (see the module text). Never stored."""
    raise NotImplementedError("step 6: expiry_report")


def expiry_words(report) -> str:
    """'EXPIRED (model changed, seen 2026-12-05)' for an expired report."""
    raise NotImplementedError("step 6: expiry_words")


def status_words(report) -> str:
    """The status line of a status_report: 'EXPIRED (model changed, seen 2026-12-05). Was: no finding', or the status."""
    raise NotImplementedError("step 6: status_words")


def refuse_expired(record, *, lines, now, detector) -> None:
    """Refuse (record_expired) a run of an expired record."""
    raise NotImplementedError("step 6: refuse_expired")


def declare_model_change(engine, hypothesis_id, *, revision, why, ledger, now=None) -> dict:
    """A person declares that the model of this record changed: one model_change_declared ledger line."""
    raise NotImplementedError("step 6: declare_model_change")


__all__ = ["EXPIRY_REASONS", "Refused"]
