"""One check of the whole file (step 2, task L6).

`verify(engine, settings)` looks at everything the lock depends on and reports each problem by a
fixed code. It is itself a detector, so it must never say "all good" when something is wrong:
every code below has a test that plants that fault.

The file:
  trigger_missing            a lock trigger is not in the file
  trigger_changed            a lock trigger is there, but its text is not the expected one
  ledger_not_committed       the ledger file has changes that were not committed
  ledger_unreadable          the ledger cannot be read (not a git repository, ...)
  ledger_unknown_record      a ledger line names a record that is not in the file (a deleted record)
Each record:
  fingerprint_mismatch       the record as it is now does not give its stored fingerprint
  signature_invalid          the signature does not check out for the record as it is now (or the
                             stored key fingerprint is not the key that signed)
  ledger_line_missing        the ledger has no line for this record
  ledger_line_differs        the ledger line says something else (fingerprint, signer, time or key)
  evidence_missing / evidence_changed / evidence_seal_without_pointer / evidence_ref_not_understood
                             a run's evidence check is not "intact" or "no evidence recorded"
  first_run_at_mismatch      first_run_at is not the start of the earliest run (a run was removed)
  record_unreadable          the record cannot even be read back
"""

import uuid
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from asee.errors import Refused
from asee.evidence import CHANGED, MISSING, SEAL_WITHOUT_POINTER, check_evidence
from asee.fingerprint import compute_fingerprint, record_from_database
from asee.ledger import ledger_line, ledger_lines, uncommitted_changes, why_not_a_ledger
from asee.lock import lock_problems
from asee.models import AseeHypothesisEntry, AseeRunEntry
from asee.signing import verify_signature

PROBLEM_CODES = (
    "trigger_missing",
    "trigger_changed",
    "fingerprint_mismatch",
    "signature_invalid",
    "ledger_line_missing",
    "ledger_line_differs",
    "ledger_unknown_record",
    "ledger_not_committed",
    "evidence_missing",
    "evidence_changed",
    "evidence_seal_without_pointer",
    "first_run_at_mismatch",
    # also possible, for files that are broken in other ways:
    "evidence_ref_not_understood",
    "record_unreadable",
    "ledger_unreadable",
)

CHECKS = ("fingerprint", "signature", "ledger", "evidence", "first_run_at")
EVIDENCE_PROBLEM = {
    MISSING: "evidence_missing",
    CHANGED: "evidence_changed",
    SEAL_WITHOUT_POINTER: "evidence_seal_without_pointer",
}


@dataclass(frozen=True)
class Problem:
    code: str
    record_id: uuid.UUID | None
    message: str


@dataclass
class VerifyReport:
    problems: list = field(default_factory=list)
    # per record id: {check name: "ok" or "problem"}
    records: dict = field(default_factory=dict)
    file_checks: dict = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.problems


def verify(engine, settings) -> VerifyReport:
    report = VerifyReport()

    def problem(code, record_id, message):
        report.problems.append(Problem(code, record_id, message))

    # ---- the lock
    for name, what in lock_problems(engine):
        problem(f"trigger_{what}", None, f"The lock trigger {name} is {what}. The lock does not hold while it is.")
    report.file_checks["triggers"] = "ok" if not any(p.code.startswith("trigger_") for p in report.problems) else "problem"

    # ---- the ledger, as a whole
    try:
        why = why_not_a_ledger(settings.ledger)
        if why:
            raise OSError(f"the folder {why}")
        lines = ledger_lines(settings.ledger)
        if uncommitted_changes(settings.ledger):
            problem(
                "ledger_not_committed",
                None,
                f"The ledger file in {settings.ledger} has changes that are not committed (someone edited it by hand).",
            )
    except (OSError, Refused) as failure:
        lines = None
        problem("ledger_unreadable", None, f"The ledger in {settings.ledger} cannot be read: {failure}")
    report.file_checks["ledger"] = "ok" if not any(p.code.startswith("ledger_") for p in report.problems) else "problem"
    ledger_by_id = {line.get("id"): line for line in (lines or [])}

    # ---- each record
    with Session(engine) as session:
        record_ids = list(session.scalars(select(AseeHypothesisEntry.id)))
    for record_id in record_ids:
        report.records[record_id] = _check_record(engine, settings, record_id, ledger_by_id, lines, problem)

    # ---- ledger lines for records that are not in the file
    known = {str(record_id) for record_id in record_ids}
    for line in lines or []:
        if line.get("id") not in known:
            problem(
                "ledger_unknown_record",
                _as_id(line.get("id")),
                f"The ledger lists the record {line.get('id')} (fingerprint {line.get('fingerprint')}), "
                "but it is not in the database: it was deleted, or its registration failed after the ledger commit.",
            )
    return report


def _as_id(text):
    try:
        return uuid.UUID(str(text))
    except ValueError:
        return None


def _check_record(engine, settings, record_id, ledger_by_id, lines, problem):
    checks = dict.fromkeys(CHECKS, "ok")

    def fail(check, code, message):
        checks[check] = "problem"
        problem(code, record_id, message)

    try:
        record = record_from_database(engine, record_id)
        fingerprint_now = compute_fingerprint(record)
    except Exception as failure:  # a row so broken that it cannot be read back: say so, do not crash
        problem("record_unreadable", record_id, f"The record cannot be read back: {failure}")
        return dict.fromkeys(CHECKS, "problem")

    # 1. fingerprint
    if fingerprint_now != record["record_hash"]:
        fail(
            "fingerprint",
            "fingerprint_mismatch",
            f"The record now gives the fingerprint {fingerprint_now}, but {record['record_hash']} is stored: "
            "it was changed after signing.",
        )

    # 2. signature, for the record AS IT IS NOW
    check = verify_signature(
        fingerprint_now,
        record["signature"],
        principal=record["human_signer"],
        allowed_signers=settings.allowed_signers,
        ssh_keygen=settings.ssh_keygen,
    )
    if not check.valid:
        fail("signature", "signature_invalid", f"The signature does not check out: {check.reason}")
    elif check.key_fingerprint != record["signer_key_fingerprint"]:
        fail(
            "signature",
            "signature_invalid",
            f"The record says it was signed with {record['signer_key_fingerprint']}, "
            f"but the signature was made with {check.key_fingerprint}.",
        )

    # 3. ledger
    if lines is None:
        checks["ledger"] = "problem"
    else:
        line = ledger_by_id.get(str(record_id))
        if line is None:
            fail("ledger", "ledger_line_missing", "The ledger has no line for this record.")
        else:
            expected = ledger_line(record)
            different = sorted(name for name in expected if line.get(name) != expected[name])
            if different:
                fail("ledger", "ledger_line_differs", f"The ledger line disagrees with the record on: {', '.join(different)}.")

    # 4. evidence of each run, and 5. first_run_at
    with Session(engine) as session:
        runs = session.execute(
            select(AseeRunEntry.id, AseeRunEntry.started_at).where(AseeRunEntry.hypothesis_id == record_id)
        ).all()
    for run_id, _ in runs:
        try:
            answer = check_evidence(engine, run_id)
        except Refused as refusal:
            fail("evidence", "evidence_ref_not_understood", f"Run {run_id}: {refusal}")
            continue
        if answer in EVIDENCE_PROBLEM:
            fail("evidence", EVIDENCE_PROBLEM[answer], f"Run {run_id}: the evidence check says '{answer}'.")
    earliest = min((started for _, started in runs), default=None)
    if earliest != record["first_run_at"]:
        fail(
            "first_run_at",
            "first_run_at_mismatch",
            f"first_run_at is {record['first_run_at']}, but the earliest run now starts at {earliest}: "
            "a run is missing (or was added without the lock).",
        )
    return checks
