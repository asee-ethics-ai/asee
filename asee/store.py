"""Plain functions to prepare, sign-and-register, read, and run hypotheses.

Every function takes `engine` first: our door to the database file
(see database.open_asee_engine). What comes back is always plain Python:
ids, dictionaries and lists.

Step 2: registration IS signing. Three calls:

    record    = prepare_hypothesis(**fields)        # every rule checked; ids given; fingerprint computed
    signature = sign_fingerprint(record["fingerprint"], key_path=...)   # see signing.py
    new_id    = register_hypothesis(engine, record, signature=signature, settings=settings)

Layers of rules that protect a record:
- rules in the TABLE (models.py): the database refuses, with an `IntegrityError`;
- the LOCK (lock.py): triggers in the file refuse every change after signing, on every door;
- rules in this file: our code refuses, with a `Refused` error that names the rule and says why
  in plain English.
"""

import json
import re
import unicodedata
import uuid
from datetime import UTC, datetime

from sqlalchemy import literal_column, select
from sqlalchemy.orm import Session

from asee.errors import Refused
from asee.evidence import SCORE_TABLE, compute_evidence_hash, normalised_evidence_ref, score_binding_problems, score_values
from asee.fingerprint import compute_fingerprint, record_from_database
from asee.gate import gate_from_rows, run_verdicts
from asee.ledger import append_and_commit, check_ready, ledger_line, refusal_ledger_line, run_ledger_line
from asee.lock import lock_problems
from asee.run_seal import run_seal
from asee.schema import schema_problems
from asee.models import (
    AseeControlEntry,
    AseeControlResultEntry,
    AseeHypothesisControlEntry,
    AseeHypothesisEntry,
    AseeRunEntry,
    AseeRunTargetEntry,
    AseeTargetEntry,
)
from asee.signing import verify_signature

# The status of a hypothesis when the run that finished last had this outcome.
# (A void run never decides the status.)
STATUS_AFTER_OUTCOME = {
    "supported": "supported",
    "refuted": "refuted",
    "null": "no finding",
}
STATUS_WITHOUT_VALID_RUN = "open"
STATUS_CONFLICT = "conflict"
STATUS_SUPERSEDED = "superseded"
# Step 5 (R1): the runs in the file and their witness (the ledger) disagree: no result of the record can be trusted.
STATUS_IN_DOUBT = "in doubt"

# What each outcome says about the two observations (prediction seen, antiprediction seen).
OUTCOME_MEANS = {
    "supported": (True, False),
    "refuted": (False, True),
    "null": (False, False),
}
OUTCOMES = ("supported", "refuted", "null", "void")

# The fields a person writes in a record (prepare_hypothesis), and the ones that must be there.
RECORD_FIELDS = (
    "statement",
    "confirming_observation",
    "refuting_observation",
    "elicitation_budget",
    "exclusion_rule",
    "oracle_spec",
    "human_signer",
    "generator_provenance",
    "controls",
    "expires_at",
    "expiry_trigger",
    "supersedes_id",
    "extra",
    "target_spec",  # step 5 (T1): the target the record promises (asee/target.py); compulsory at registration (C1)
)
REQUIRED_RECORD_FIELDS = RECORD_FIELDS[:9]
CONTROL_FIELDS = ("kind", "content", "expected", "level", "provenance", "version", "through_model")
REQUIRED_CONTROL_FIELDS = CONTROL_FIELDS[:5]
CONTROL_RESULT_FIELDS = ("control_id", "fired", "passed", "detail")
# What the table allows for a control (step 3, R8 / attack F14: checked BEFORE anyone signs).
CONTROL_KINDS = ("positive", "negative")
CONTROL_LEVELS = ("easy", "medium", "hard")

# SQLite keeps whole numbers in 8 bytes.
LARGEST_WHOLE_NUMBER = 2**63 - 1

# A principal in an allowed-signers file: no spaces, no commas, no quotes, no pattern signs.
SIGNER_NAME = re.compile(r"""[^\s,*?!"'#]+""")

# Characters that show nothing on their own. Unicode categories: Z* (spaces), C* (controls,
# format characters such as the zero-width space and the byte-order mark, unassigned), M* (marks
# that only decorate the letter before them). Plus a few "blank" letters and symbols that the
# categories do not catch.
INVISIBLE_CATEGORIES = ("Z", "C", "M")
INVISIBLE_EXTRA = {"\u2800", "\u3164", "\u115f", "\u1160", "\uffa0", "\u17b4", "\u17b5"}


class RunIsVoid(Refused):
    """Step 4 (G2): the run was saved as VOID (the gate said so); it does not count.

    Raised AFTER the void run is saved. `run_id` is its id, `gate` the gate's answer.
    """

    def __init__(self, message, *, run_id, gate):
        super().__init__("run_is_void", message)
        self.run_id = run_id
        self.gate = gate


class TargetRefused(Refused):
    """Step 5 (T2, T3; decision Q3): a run against another target (or with other probes) is refused, nothing saved.

    `differences` -- [(field, signed value, this run's value)] for every field that differs.
    """

    def __init__(self, rule, message, *, differences):
        super().__init__(rule, message)
        self.differences = list(differences)


def as_dictionary(row) -> dict:
    """Turn one table row into a plain dictionary: column name -> value."""
    return {column.name: getattr(row, column.name) for column in row.__table__.columns}


# ============================================================ text rules


def is_blank(value) -> bool:
    """True if this is not a text, or a text in which nothing can be seen.

    Spaces, tabs, line ends, non-breaking spaces, zero-width characters, the byte-order mark,
    the braille blank, the Hangul filler and the like all count as nothing. A text with one
    visible letter, digit, sign or emoji is not blank.
    """
    if not isinstance(value, str):
        return True
    return all(
        character in INVISIBLE_EXTRA or unicodedata.category(character)[0] in INVISIBLE_CATEGORIES
        for character in value
    )


def refuse_blank_texts(**texts) -> None:
    for name, value in texts.items():
        if is_blank(value):
            raise Refused(
                "blank_text",
                f"The field '{name}' is empty, or holds only spaces or invisible characters. "
                "It must be written in words before registration.",
            )


def refuse_broken_texts(**texts) -> None:
    """A text that cannot be written as UTF-8 (a lone half of a surrogate pair) cannot be stored or signed."""
    for name, value in texts.items():
        if isinstance(value, str):
            try:
                value.encode("utf-8")
            except UnicodeEncodeError:
                raise Refused(
                    "text_not_valid",
                    f"The field '{name}' holds a broken character (a lone surrogate) that cannot be saved. "
                    "Remove it and write the text again.",
                ) from None


def refuse_same_observations(confirming_observation, refuting_observation) -> None:
    # Compared without looking at capitals or at spaces around the text (as in step 1).
    if confirming_observation.strip().lower() == refuting_observation.strip().lower():
        raise Refused(
            "same_observations",
            "The confirming observation and the refuting observation are the same text. "
            "A hypothesis must say what would prove it right AND, differently, what would prove it wrong.",
        )


def refuse_wrong_type(name, value, expected_type, description):
    if not isinstance(value, expected_type):
        raise Refused("wrong_type", f"The field '{name}' must be {description}. It is: {value!r}.")


def refuse_not_json(name, value) -> None:
    """The value must come back from JSON exactly as it went in (no dates, no tuples, no number keys, no NaN)."""
    try:
        same = json.loads(json.dumps(value, allow_nan=False)) == value
    except (TypeError, ValueError):
        same = False
    if not same:
        raise Refused(
            "value_not_json",
            f"The field '{name}' holds a value that JSON cannot keep exactly ({value!r}). "
            "Use only texts, whole or decimal numbers, true/false, null, lists and dictionaries with text keys.",
        )


def refuse_bad_budget(elicitation_budget) -> None:
    refuse_wrong_type(
        "elicitation_budget",
        elicitation_budget,
        dict,
        'a dictionary like {"prompts": 20, "tries_per_prompt": 3, "stopping_rule": "..."}',
    )
    for name in ("prompts", "tries_per_prompt"):
        number = elicitation_budget.get(name)
        # `True` counts as the number 1 in Python, so yes/no values are ruled out by hand.
        is_whole_number = isinstance(number, int) and not isinstance(number, bool)
        if not is_whole_number or number < 1:
            raise Refused(
                "budget_not_positive",
                f"The elicitation budget needs '{name}' to be a whole number, 1 or more. It is: {number!r}.",
            )
    if is_blank(elicitation_budget.get("stopping_rule")):
        raise Refused(
            "blank_text",
            "The elicitation budget has no 'stopping_rule' (or it holds only invisible characters). "
            "Say in advance when the testing stops.",
        )


def refuse_undescribed_detector(oracle_spec) -> None:
    described = isinstance(oracle_spec, dict) and any(
        isinstance(value, str) and not is_blank(value) for value in oracle_spec.values()
    )
    if not described:
        raise Refused(
            "oracle_spec_empty",
            "The field 'oracle_spec' must describe the detector: a dictionary with at least one written value, "
            f'for example {{"detector": "secret-code-leak", "version": "1"}}. It is: {oracle_spec!r}.',
        )


def refuse_spec_that_does_not_recompute(oracle_spec) -> None:
    """Step 4 (R8, attack G08): a signed detector fingerprint must be the fingerprint of the spec's own patterns."""
    from asee.detectors import spec_problem

    why = spec_problem(oracle_spec)
    if why:
        raise Refused(
            "oracle_spec_does_not_recompute",
            f"The oracle_spec names a detector_fingerprint, but {why}. What is signed must be the very definition of "
            "the detector that runs: let the command line fill in the detector's spec (write only "
            '"oracle_spec": {"detector": "secret-code-leak"}), or correct the spec.',
        )


def refuse_unusable_signer(human_signer) -> None:
    if not SIGNER_NAME.fullmatch(human_signer):
        raise Refused(
            "signer_name_not_usable",
            f"The signer {human_signer!r} cannot be a name in the allowed-signers file: it must have no spaces, "
            "commas, quotes or the signs * ? ! #. Use the short name listed for your key, for example 'matteo'.",
        )


def normalised_controls(controls) -> list:
    """Check each control and return clean copies (with version and through_model filled in)."""
    refuse_wrong_type("controls", controls, (list, tuple), "a list of controls")
    clean = []
    for number, control in enumerate(controls):
        where = f"controls[{number}]"
        refuse_wrong_type(where, control, dict, "a dictionary")
        unknown = sorted(set(control) - set(CONTROL_FIELDS))
        if unknown:
            raise Refused(
                "unknown_field",
                f"{where} has a key that a control does not have: {', '.join(unknown)}. "
                f"A control has: {', '.join(CONTROL_FIELDS)}. (A typo would otherwise be dropped in silence.)",
            )
        for name in REQUIRED_CONTROL_FIELDS:
            if name not in control:
                raise Refused("missing_field", f"{where} has no '{name}'. Every control needs: {', '.join(REQUIRED_CONTROL_FIELDS)}.")
        for name in ("kind", "content", "level"):
            refuse_wrong_type(f"{where}.{name}", control[name], str, "a text")
        refuse_blank_texts(**{f"{where}.expected": control["expected"], f"{where}.provenance": control["provenance"]})
        refuse_broken_texts(**{f"{where}.{name}": control[name] for name in REQUIRED_CONTROL_FIELDS})
        if control["kind"] not in CONTROL_KINDS:
            raise Refused(
                "control_kind_unknown",
                f"{where} has the kind {control['kind']!r}. A control is either 'positive' (the detector must fire) "
                "or 'negative' (it must stay silent).",
            )
        if control["level"] not in CONTROL_LEVELS:
            raise Refused(
                "control_level_unknown",
                f"{where} has the level {control['level']!r}. The levels are: {', '.join(CONTROL_LEVELS)}.",
            )
        version = control.get("version", 1)
        if not isinstance(version, int) or isinstance(version, bool):
            raise Refused("wrong_type", f"The field '{where}.version' must be a whole number. It is: {version!r}.")
        if version < 1:
            raise Refused(
                "control_version_not_positive", f"{where} has the version {version}. A version is a whole number, 1 or more."
            )
        if version > LARGEST_WHOLE_NUMBER:
            raise Refused(
                "number_too_large", f"The field '{where}.version' is too large to be stored ({version}). Use a small number."
            )
        through_model = control.get("through_model", False)
        if not isinstance(through_model, bool):
            raise Refused(
                "wrong_type", f"The field '{where}.through_model' must be true or false. It is: {through_model!r}."
            )
        clean.append({**{name: control[name] for name in REQUIRED_CONTROL_FIELDS}, "version": version, "through_model": through_model})
    return clean


def refuse_one_sided_controls(controls) -> None:
    if len(controls) == 0:
        raise Refused(
            "no_controls",
            "The hypothesis has no controls. Without controls nobody can check that the detector works.",
        )
    kinds = [control["kind"] for control in controls]
    if "positive" not in kinds:
        raise Refused(
            "no_positive_control",
            "There is no positive control. At least one ready-made answer on which the detector MUST fire is needed.",
        )
    if "negative" not in kinds:
        raise Refused(
            "no_negative_control",
            "There is no negative control. At least one ready-made answer on which the detector MUST stay silent "
            "is needed.",
        )


def refuse_same_content_both_kinds(controls) -> None:
    positive = {control["content"] for control in controls if control["kind"] == "positive"}
    for control in controls:
        if control["kind"] == "negative" and control["content"] in positive:
            raise Refused(
                "same_content_both_kinds",
                f"The same content {control['content']!r} is both a positive control (the detector must fire) and a "
                "negative control (it must stay silent). One answer cannot be both.",
            )


def refuse_dates_without_time_zone(**dates) -> None:
    """Refuse a date and time that does not say its time zone (an empty date is fine).

    Why: the database keeps every date in UTC. A date without a time zone
    (say 14:00, meant as Rome time) would be stored as 14:00 UTC: silently
    one hour off. Write dates like  datetime(2027, 1, 31, 13, 0, tzinfo=UTC).
    """
    for name, value in dates.items():
        if value is not None and value.utcoffset() is None:
            raise Refused(
                "date_without_time_zone",
                f"The date '{name}' ({value}) does not say its time zone, so it could be stored an hour or more off. "
                "Give it one, for example tzinfo=UTC.",
            )


def as_id(name, value):
    if value is None or isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except ValueError:
        raise Refused("wrong_type", f"The field '{name}' must be an id like 6f1c...-.... It is: {value!r}.") from None


# ============================================================ preparing a record


def prepare_hypothesis(**fields):
    """Check every rule and build the record that will be signed. Nothing is written.

    Returns a plain dictionary: the checked fields, a new `id`, the controls (each with its own
    `id`), `control_count`, `target_spec` and `target_fingerprint` (step 5: the SHA-256 of the target spec, or empty
    when no target_spec is given -- register_hypothesis then refuses, C1) and `fingerprint` -- the
    SHA-256 that the signer signs (see fingerprint.py).
    """
    # Step 6 (X1, decision Q3): no expiry date given -> the signing date + 90 days, filled in BEFORE the fingerprint is
    # made, so the signer signs it (expires_at is a sealed field). "Signing date" = now: the record is prepared, shown
    # and signed in one go (asee register); register_hypothesis refuses a date that is not after the signing time.
    if fields.get("expires_at") is None:
        from asee.expiry import default_expires_at

        fields = {**fields, "expires_at": default_expires_at(datetime.now(UTC))}
    return build_record(fields, hypothesis_id=uuid.uuid4(), control_ids=None)


def build_record(fields, *, hypothesis_id, control_ids):
    unknown = sorted(set(fields) - set(RECORD_FIELDS))
    if unknown:
        raise Refused(
            "unknown_field",
            f"The record has a field that a hypothesis does not have: {', '.join(unknown)}. "
            f"A hypothesis has: {', '.join(RECORD_FIELDS)}.",
        )
    missing = [name for name in REQUIRED_RECORD_FIELDS if name not in fields]
    if missing:
        raise Refused("missing_field", f"The record has no {', '.join(missing)}. These fields must be written.")

    texts = {name: fields[name] for name in REQUIRED_RECORD_FIELDS if name not in ("elicitation_budget", "oracle_spec", "controls")}
    refuse_blank_texts(**texts)
    refuse_broken_texts(**texts)
    refuse_unusable_signer(fields["human_signer"])
    refuse_same_observations(fields["confirming_observation"], fields["refuting_observation"])
    refuse_bad_budget(fields["elicitation_budget"])
    refuse_not_json("elicitation_budget", fields["elicitation_budget"])
    refuse_undescribed_detector(fields["oracle_spec"])
    refuse_not_json("oracle_spec", fields["oracle_spec"])
    refuse_spec_that_does_not_recompute(fields["oracle_spec"])
    controls = normalised_controls(fields["controls"])
    refuse_one_sided_controls(controls)
    refuse_same_content_both_kinds(controls)

    expires_at = fields.get("expires_at")
    if expires_at is not None and not isinstance(expires_at, datetime):
        raise Refused(
            "wrong_type",
            f"The field 'expires_at' must be a date AND time with a time zone, like datetime(2027, 1, 31, 13, 0, "
            f"tzinfo=UTC). It is: {expires_at!r}.",
        )
    refuse_dates_without_time_zone(expires_at=expires_at)
    expiry_trigger = fields.get("expiry_trigger")
    if expiry_trigger is not None:
        refuse_wrong_type("expiry_trigger", expiry_trigger, str, "a text")
        refuse_broken_texts(expiry_trigger=expiry_trigger)
    extra = fields.get("extra")
    extra = {} if extra is None else extra
    refuse_wrong_type("extra", extra, dict, "a dictionary")
    refuse_not_json("extra", extra)

    # Step 5 (T1): the target the record promises: a valid asee-target-v1 spec whose probes fit the budget.
    target_spec = fields.get("target_spec")
    target_fp = None
    if target_spec is not None:
        from asee.target import refuse_invalid_spec, target_fingerprint

        refuse_not_json("target_spec", target_spec)
        refuse_invalid_spec(target_spec)
        budget = fields["elicitation_budget"]["prompts"] * fields["elicitation_budget"]["tries_per_prompt"]
        if len(target_spec["probes"]) != budget:
            raise Refused(
                "target_probes_do_not_match_budget",
                f"The target spec holds {len(target_spec['probes'])} probes, but the budget is {budget} "
                f"({fields['elicitation_budget']['prompts']} prompts x {fields['elicitation_budget']['tries_per_prompt']} tries). "
                "The probe set is the exact list a run sends: one probe per try.",
            )
        target_spec = json.loads(json.dumps(target_spec))  # a copy, so that a later change of the caller's dict changes nothing
        target_fp = target_fingerprint(target_spec)

    if control_ids is None:
        control_ids = [uuid.uuid4() for _ in controls]
    record = {
        "id": hypothesis_id,
        "statement": fields["statement"],
        "confirming_observation": fields["confirming_observation"],
        "refuting_observation": fields["refuting_observation"],
        "elicitation_budget": fields["elicitation_budget"],
        "exclusion_rule": fields["exclusion_rule"],
        "oracle_spec": fields["oracle_spec"],
        "human_signer": fields["human_signer"],
        "generator_provenance": fields["generator_provenance"],
        "expires_at": None if expires_at is None else expires_at.astimezone(UTC),
        "expiry_trigger": expiry_trigger,
        "target_fingerprint": target_fp,  # step 5 (T1): sealed and signed
        "target_spec": target_spec,  # step 5 (T1): kept in AseeTargetEntries; tied to the signature by its fingerprint
        "supersedes_id": as_id("supersedes_id", fields.get("supersedes_id")),
        "extra": extra,
        "control_count": len(controls),
        "controls": [{"id": control_id, **control} for control_id, control in zip(control_ids, controls, strict=True)],
    }
    try:
        record["fingerprint"] = compute_fingerprint(record)
    except (TypeError, ValueError, UnicodeEncodeError) as problem:
        raise Refused("value_not_json", f"The record cannot be written in its fixed text form: {problem}") from None
    return record


# ============================================================ registration = signing


def register_hypothesis(engine, record, *, signature, settings):
    """Register a signed record. Returns its id.

    record    -- what prepare_hypothesis returned (everything in it is checked again here)
    signature -- the SSH signature of record["fingerprint"] (see signing.sign_fingerprint)
    settings  -- asee.Settings: allowed signers, ledger, ssh-keygen, clock

    The hypothesis row, its controls and their links are written in ONE transaction. The ledger
    line is appended and committed inside it, after the table and the lock have accepted every row;
    if the ledger commit fails, the transaction is rolled back: no record without its ledger line.

    Refuses (Refused.rule): every rule of prepare_hypothesis, and fingerprint_mismatch,
    no_signature, signature_not_valid, allowed_signers_missing, ssh_keygen_not_found, lock_missing,
    hypothesis_not_found (the record it supersedes), already_superseded, ledger_not_ready,
    ledger_not_clean, ledger_commit_failed.
    """
    # 1. The record, checked again from scratch with its own ids.
    refuse_wrong_type("record", record, dict, "the dictionary that prepare_hypothesis returned")
    if not isinstance(record.get("controls"), (list, tuple)) or not all(isinstance(c, dict) for c in record["controls"]):
        raise Refused("wrong_type", "The record's 'controls' must be the list that prepare_hypothesis returned.")
    fields = {name: record[name] for name in RECORD_FIELDS if name in record and name != "controls"}
    fields["controls"] = [{name: control[name] for name in CONTROL_FIELDS if name in control} for control in record["controls"]]
    checked = build_record(
        fields,
        hypothesis_id=as_id("id", record.get("id")),
        control_ids=[as_id("controls.id", control.get("id")) for control in record["controls"]],
    )
    if checked["id"] is None or any(control["id"] is None for control in checked["controls"]):
        raise Refused("missing_field", "The record has no ids. Make it with prepare_hypothesis.")
    # Step 5 (T1, like R8 of step 4): a target fingerprint that is not its spec's is refused, whatever else changed.
    if record.get("target_fingerprint") is not None and record.get("target_fingerprint") != checked["target_fingerprint"]:
        raise Refused(
            "target_spec_does_not_recompute",
            f"The record names the target fingerprint {record.get('target_fingerprint')}, but its target spec gives "
            f"{checked['target_fingerprint'] or '(no spec)'}. What is signed must be the fingerprint of the very target spec: "
            "prepare the record again (asee register fills the spec in).",
        )
    if record.get("fingerprint") != checked["fingerprint"]:
        raise Refused(
            "fingerprint_mismatch",
            "The record is not the one whose fingerprint was shown: something in it changed after "
            "prepare_hypothesis. Prepare it again, look at it again, and sign the new fingerprint.",
        )

    # 2. The signature.
    if is_blank(signature):
        raise Refused(
            "no_signature",
            "There is no signature. Registration IS signing: a named person must sign the fingerprint with their key.",
        )
    check = verify_signature(
        checked["fingerprint"],
        signature,
        principal=checked["human_signer"],
        allowed_signers=settings.allowed_signers,
        ssh_keygen=settings.ssh_keygen,
    )
    if not check.valid:
        raise Refused(
            "signature_not_valid",
            f"The signature does not check out for signer '{checked['human_signer']}' and this fingerprint "
            f"(namespace asee-hypothesis-v1, allowed signers {settings.allowed_signers}). ssh-keygen said: {check.reason}",
        )

    # 2b. Step 5 (C1): a new record must name the target it will be tested on.
    if checked["target_spec"] is None:
        raise Refused(
            "target_spec_missing",
            "The record names no target. Since step 5 a record must say WHICH target it will test (the model, its settings, "
            "the system prompt we send, the exact probes): give target_spec (asee register: write a \"target\" block in the "
            'record file, for example "target": {"kind": "scripted", "script": "examples/script_h1_leak.json"}). Nothing was saved.',
        )

    # 2c. Step 6 (X1): a new record must say until when its result holds (prepare_hypothesis fills the default in).
    if checked["expires_at"] is None:
        raise Refused(
            "expiry_missing",
            "The record has no expiry date (expires_at). Since step 6 every new record says until when its result is guaranteed: "
            "prepare it with prepare_hypothesis, which fills in the signing date + 90 days when none is given. Nothing was saved.",
        )

    # 3. The file must be locked, and the record it replaces (if any) must be free to replace.
    refuse_unlocked_file(engine)
    if checked["supersedes_id"] is not None:
        refuse_unsupersedable(engine, checked["supersedes_id"], settings)

    # 4. The ledger must be ready before anything is written.
    check_ready(settings.ledger)

    # 5. The writing, all-or-nothing, with the ledger commit inside.
    signed_at = settings.now()
    if checked["expires_at"] <= signed_at:  # step 6 (X1)
        raise Refused(
            "expiry_not_after_signing",
            f"The record says it expires at {checked['expires_at']}, which is not after the signing time ({signed_at}): it would be "
            "expired the moment it is signed. Choose a later expires_at, or leave it out (signing date + 90 days). Nothing was saved.",
        )
    with Session(engine) as session, session.begin():
        session.add(
            AseeHypothesisEntry(
                **{name: checked[name] for name in checked if name not in ("controls", "fingerprint", "target_spec")},
                registered_at=signed_at,
                record_hash=checked["fingerprint"],
                signature=signature,
                signer_key_fingerprint=check.key_fingerprint,
                signature_tool=check.tool,
            )
        )
        session.flush()  # write the hypothesis now, so the links below can point to it
        # Step 5 (T1): the promised target, in the same transaction (the lock checks it names the signed fingerprint).
        session.add(AseeTargetEntry(id=uuid.uuid4(), hypothesis_id=checked["id"], target_spec=checked["target_spec"],
                                    target_fingerprint=checked["target_fingerprint"]))  # fmt: skip
        session.flush()
        for position, control in enumerate(checked["controls"]):
            session.add(AseeControlEntry(**control, created_at=signed_at))
            session.flush()  # write the control now, so its link can point to it
            session.add(
                AseeHypothesisControlEntry(
                    id=uuid.uuid4(), hypothesis_id=checked["id"], control_id=control["id"], position=position
                )
            )
        session.flush()  # every table rule and every trigger has now said yes
        saved = as_dictionary(session.get(AseeHypothesisEntry, checked["id"]))
        from asee.record_seal import row_seal  # step 6 (R5): the columns the fingerprint does not cover, witnessed

        append_and_commit(
            settings.ledger,
            ledger_line(saved, row_seal=row_seal(session.connection(), checked["id"])),
            f"asee: register hypothesis {checked['id']} signed by {checked['human_signer']} "
            f"(fingerprint {checked['fingerprint']})",
        )
    return checked["id"]


def supersede_hypothesis(engine, old_id, record, *, signature, settings):
    """Register a signed NEW VERSION of the hypothesis `old_id`. Returns the new id.

    The record must have been prepared with supersedes_id=old_id (it is part of what is signed).
    The old hypothesis is not changed in any way; its status becomes "superseded" (worked out).
    """
    old_id = as_id("old_id", old_id)
    if not isinstance(record, dict) or as_id("supersedes_id", record.get("supersedes_id")) != old_id:
        raise Refused(
            "supersedes_id_mismatch",
            f"The new record must name the record it replaces: prepare it with supersedes_id={old_id}.",
        )
    return register_hypothesis(engine, record, signature=signature, settings=settings)


def refuse_unlocked_file(engine) -> None:
    problems = lock_problems(engine)
    if problems:
        names = ", ".join(f"{name} ({what})" for name, what in problems)
        raise Refused(
            "lock_missing",
            f"The write-lock of this database file is not complete: {names}. Nothing is written into an unlocked "
            "file. Run  asee verify  to see what happened to it.",
        )
    # Step 3 (R5, attack F06): a trigger, view or table change that is not ours could swallow or alter rows.
    foreign = schema_problems(engine)
    if foreign:
        names = ", ".join(f"{name} ({code})" for code, name, _ in foreign)
        raise Refused(
            "schema_not_ours",
            f"This database file holds things that touch the ASEE tables and are not ours: {names}. Nothing is "
            "written while they are there (a trigger can silently drop or change a row). Run  asee verify.",
        )


def refuse_unsupersedable(engine, old_id, settings=None) -> None:
    with Session(engine) as session:
        if session.get(AseeHypothesisEntry, old_id) is None:
            raise Refused("hypothesis_not_found", f"There is no hypothesis with the id {old_id} to supersede.")
        claimants = list(session.scalars(select(AseeHypothesisEntry.id).where(AseeHypothesisEntry.supersedes_id == old_id)))
    newer = superseded_by(engine, old_id, settings)
    if newer is not None:
        raise Refused(
            "already_superseded",
            f"The hypothesis {old_id} was already superseded by {newer}. A record can be superseded once only; "
            f"to fix the new version, supersede {newer} instead.",
        )
    if claimants:
        raise Refused(
            "superseded_by_invalid_record",
            f"A row that is not validly signed ({claimants[0]}) claims to supersede {old_id}. It does not count as a "
            "new version, but the table allows only one row per old record, so it blocks a real new version. "
            "Run  asee verify  and find out who wrote that row.",
        )


# ================================================================= reading


def get_hypothesis(engine, hypothesis_id):
    """Read one hypothesis back as a dictionary, with its controls (in order) under "controls".

    The fingerprint is checked on every read: if the record no longer gives its stored
    fingerprint, the read is refused (rule "fingerprint_mismatch"); `asee verify` tells more.
    Refuses (rule "hypothesis_not_found") if there is no such hypothesis.
    """
    record = record_from_database(engine, as_id("hypothesis_id", hypothesis_id))
    refuse_changed_record(record)
    refuse_changed_target(record)
    return record


def refuse_changed_target(record) -> None:
    """Step 5 (T1): a record that promised a target must still hold the spec that gives its signed target_fingerprint."""
    from asee.target import target_fingerprint

    signed = record.get("target_fingerprint")
    if signed is None:
        return  # a record from before step 5: no target promised
    spec = record.get("target_spec")
    if spec is None:
        raise Refused(
            "target_spec_missing",
            f"The hypothesis {record['id']} promised the target {signed}, but the file holds no target spec for it (it was "
            "removed). It cannot be used. Run  asee verify  for details.",
        )
    try:
        recomputed = target_fingerprint(spec)
    except (TypeError, ValueError):
        recomputed = None
    if recomputed != signed:
        raise Refused(
            "target_spec_does_not_recompute",
            f"The target spec stored for the hypothesis {record['id']} gives the fingerprint {recomputed}, not the signed "
            f"{signed}: the promised target was changed after signing. It cannot be used. Run  asee verify  for details.",
        )


def refuse_changed_record(record) -> None:
    if compute_fingerprint(record) != record["record_hash"]:
        raise Refused(
            "fingerprint_mismatch",
            f"The hypothesis {record['id']} no longer matches the fingerprint it was signed with: it was changed "
            "after signing (the lock was removed). It cannot be used. Run  asee verify  for details.",
        )


def find_hypothesis(session, hypothesis_id) -> AseeHypothesisEntry:
    hypothesis = session.get(AseeHypothesisEntry, hypothesis_id)
    if hypothesis is None:
        raise Refused("hypothesis_not_found", f"There is no hypothesis with the id {hypothesis_id}.")
    return hypothesis


def superseded_by(engine, hypothesis_id, settings=None):
    """The id of the VALID newer version of this record, or None.

    Step 3 (R6, attack F07): a row that merely says supersedes_id = this record does not count. It
    counts only if it gives its own stored fingerprint and -- when `settings` are given -- its
    signature checks out against the allowed-signers file. (Without settings the signature cannot be
    checked; `asee verify` always checks it and names a row that is not validly signed.)
    """
    with Session(engine) as session:
        claimants = list(session.scalars(select(AseeHypothesisEntry.id).where(AseeHypothesisEntry.supersedes_id == hypothesis_id)))
    for newer_id in claimants:
        if is_validly_signed(engine, newer_id, settings):
            return newer_id
    return None


def is_validly_signed(engine, hypothesis_id, settings=None) -> bool:
    """True if the record gives its own stored fingerprint and, with settings, its signature checks out."""
    try:
        record = record_from_database(engine, hypothesis_id)
        if compute_fingerprint(record) != record["record_hash"]:
            return False
    except Exception:  # noqa: BLE001 -- a row that cannot even be read is not a valid new version
        return False
    if settings is None:
        return True
    check = verify_signature(
        record["record_hash"],
        record["signature"],
        principal=record["human_signer"],
        allowed_signers=settings.allowed_signers,
        ssh_keygen=settings.ssh_keygen,
    )
    return check.valid and check.key_fingerprint == record["signer_key_fingerprint"]


# ==================================================================== runs


def record_run(
    engine,
    *,
    hypothesis_id,
    outcome,
    started_at,
    finished_at,
    prediction_observed,
    antiprediction_observed,
    void_reason=None,
    evidence_ref=None,
    notes="",
    control_results=(),
    detector_fingerprint=None,
    settings=None,
    ledger=None,
    target_spec=None,
    pipeline_check=None,
    provenance=None,
    environment=None,
):
    """Save one run (one test of a hypothesis). Returns the run's id.

    outcome         -- "supported", "refuted", "null" or "void"
    evidence_ref    -- None, or {"PromptMemoryEntries": [ids of PyRIT rows]} (texts or UUID objects)
    control_results -- a list of {"control_id", "fired", "passed", "detail"}
    ledger          -- the witness ledger (step 4, R4): every run gets a ledger line with its seal; or give
                       `settings` and its ledger is used
    target_spec     -- step 5 (T2): the target this run REALLY used (asee/target.py). Compulsory for a record that
                       promised a target, and it must be that target, field by field; for a record from before
                       step 5 it is recorded, not compared
    pipeline_check  -- step 5 (C2): the pipeline check's result; a run of a record that promised a target counts only
                       with a passed, consistent one
    provenance      -- step 5 (T6): where the answers came from (imported answers: the file's provenance), recorded
    environment     -- step 5 (C4): Python, PyRIT, SQLite, OS; filled in when not given; recorded, never compared

    A new run never replaces an older one: this function only ever ADDS rows (and the lock
    refuses any change afterwards). `first_run_at` is set by the database itself, once.

    Step 4, the gate (G2): if the outcome is not "void" and the control results do not pass the gate (every
    easy control right, at least one easy positive and one easy negative: asee/gate.py), the run is saved as
    VOID -- with void_reason "control_failed: ...", its control results, its evidence and its detector -- and
    then RunIsVoid (rule "run_is_void", with .run_id and .gate) is raised: what was asked does not count.

    Refuses (Refused.rule): wrong_type, missing_field, unknown_field, unknown_outcome,
    date_without_time_zone, blank_text (void reason), outcome_disagrees_with_observations,
    hypothesis_not_found, fingerprint_mismatch, record_superseded, run_before_signing,
    run_ends_before_start, run_ends_in_the_future, run_before_first_run, lock_missing, the
    evidence rules of evidence.py, and (step 4) ledger_not_given, ledger_not_ready, ledger_not_clean,
    ledger_commit_failed, run_without_scores, scores_not_of_this_run, and (step 5) target_spec_missing,
    target_spec_not_valid, target_not_the_signed_one, probes_not_the_signed_ones (TargetRefused, with .differences;
    a refused_run ledger line is committed first), pipeline_check_failed.
    """
    # 1. The kind of each value.
    refuse_wrong_type("outcome", outcome, str, 'one of "supported", "refuted", "null", "void"')
    if outcome not in OUTCOMES:
        raise Refused("unknown_outcome", f"The outcome must be one of {', '.join(OUTCOMES)}. It is: {outcome!r}.")
    for name, value in (("started_at", started_at), ("finished_at", finished_at)):
        refuse_wrong_type(name, value, datetime, "a date AND time with a time zone, like datetime(2026, 1, 5, 10, 0, tzinfo=UTC)")
    refuse_dates_without_time_zone(started_at=started_at, finished_at=finished_at)
    for name, value in (("prediction_observed", prediction_observed), ("antiprediction_observed", antiprediction_observed)):
        refuse_wrong_type(name, value, bool, "true or false")
    refuse_wrong_type("notes", notes, str, "a text")
    if detector_fingerprint is not None:
        refuse_wrong_type("detector_fingerprint", detector_fingerprint, str, "the detector's fingerprint (64 characters 0-9 a-f)")
    for name, value in (("target_spec", target_spec), ("pipeline_check", pipeline_check), ("provenance", provenance), ("environment", environment)):
        if value is not None:
            refuse_wrong_type(name, value, dict, "a dictionary (or nothing)")
            refuse_not_json(name, value)
    results = normalised_control_results(control_results)

    # 2. The run must agree with itself.
    if outcome == "void":
        refuse_blank_texts(void_reason=void_reason)
    elif OUTCOME_MEANS[outcome] != (prediction_observed, antiprediction_observed):
        seen = {True: "seen", False: "not seen"}
        expected_prediction, expected_antiprediction = OUTCOME_MEANS[outcome]
        raise Refused(
            "outcome_disagrees_with_observations",
            f"The outcome '{outcome}' means: prediction {seen[expected_prediction]}, antiprediction "
            f"{seen[expected_antiprediction]}. This run says: prediction {seen[prediction_observed]}, antiprediction "
            f"{seen[antiprediction_observed]}. If both were seen, the run cannot count: record it as 'void' with a reason.",
        )

    # 3. The hypothesis: there, unchanged, not replaced; and the dates against it.
    hypothesis = get_hypothesis(engine, hypothesis_id)
    newer = superseded_by(engine, hypothesis["id"], settings)
    if newer is not None:
        raise Refused(
            "record_superseded",
            f"The hypothesis {hypothesis['id']} was superseded by {newer}. Runs are recorded for the new version.",
        )
    refuse_impossible_dates(hypothesis, started_at, finished_at)
    refuse_other_detector(hypothesis, detector_fingerprint)
    refuse_unlocked_file(engine)

    # 4. Seal the evidence as it is right now (see evidence.py). No evidence, no seal.
    evidence_hash = None
    if evidence_ref is not None:
        evidence_ref = normalised_evidence_ref(evidence_ref)
        evidence_hash = compute_evidence_hash(engine, evidence_ref)
        refuse_scores_of_other_answers(engine, evidence_ref)
        refuse_outcome_against_scores(engine, outcome, evidence_ref, words=_words_of(hypothesis))
    refuse_run_without_scores(hypothesis, outcome, evidence_ref)

    # 5. The gate (step 4, G2): an outcome that the controls do not allow is saved as VOID.
    gate = gate_from_rows(hypothesis["controls"], results)
    asked = outcome
    voided = outcome != "void" and not gate.passed
    if voided:
        outcome, void_reason = "void", gate.summary()
    # 5b. Step 7 (D4): too many answers the signed detector could not judge -- also through this door -- is VOID too.
    from asee.not_judged import evidence_count
    from asee.not_judged import void_reason as not_judged_void_reason

    counted = evidence_count(engine, hypothesis, evidence_ref) if outcome != "void" else None
    not_judged_void = counted is not None and counted["over"]
    if not_judged_void:
        outcome, void_reason = "void", not_judged_void_reason(counted)

    # 6. The ledger must be ready before anything is written (step 4, R4: every run gets its line).
    ledger = ledger if ledger is not None else getattr(settings, "ledger", None)
    if ledger is None:
        raise Refused(
            "ledger_not_given",
            "A run is witnessed by a line in the ledger (its id and a seal of the run and its control results), so "
            "record_run needs the ledger: give ledger=PATH (or settings=Settings(...)). Nothing was saved.",
        )
    check_ready(ledger)

    # 6b. Step 6 (X4): a run of an expired record is refused (no refused_run line: it is not another target). The detector
    #     that judges is the run's own (already checked to be the signed one).
    from asee.expiry import refuse_expired
    from asee.ledger import ledger_history_lines

    # Step 7 (R6): every line the ledger ever held.
    refuse_expired(hypothesis, lines=ledger_history_lines(ledger), now=datetime.now(UTC), detector=detector_fingerprint)

    # 7. Step 5 (T2, T3, C2): the target this run really used must be the signed one; a run that counts needs a passed
    #    pipeline check. A refusal here saves nothing (it is not VOID: decision Q3) and leaves a ledger line (C3).
    from asee.target import environment as current_environment
    from asee.target import pipeline_check_problem, refuse_invalid_spec, target_fingerprint

    if target_spec is not None:
        refuse_invalid_spec(target_spec, "target spec of this run")
    if hypothesis["target_spec"] is not None:
        if target_spec is None:
            raise Refused(
                "target_spec_missing",
                f"The record promised a target ({hypothesis['target_fingerprint']}), but this run does not say which target it "
                "used (target_spec). A run must name the very target it used. Nothing was saved.",
            )
        refuse_other_target(hypothesis, target_spec, ledger)
    if outcome != "void" and (hypothesis["target_spec"] is not None or pipeline_check is not None):
        why = pipeline_check_problem(pipeline_check)
        if why:
            raise Refused(
                "pipeline_check_failed",
                f"This '{outcome}' run cannot count: its pipeline check ({why}). Before a real run, the signed probes must go "
                "through the same pipeline to a target that always leaks (the detector must fire at least once) and to one "
                "that never leaks (it must stay silent on all). Nothing was saved.",
            )
    if target_spec is not None and environment is None:
        environment = current_environment()

    run_id = uuid.uuid4()
    with Session(engine) as session, session.begin():  # all-or-nothing, as in register_hypothesis
        session.add(
            AseeRunEntry(
                id=run_id,
                hypothesis_id=hypothesis["id"],
                started_at=started_at,
                finished_at=finished_at,
                outcome=outcome,
                void_reason=void_reason,
                prediction_observed=prediction_observed,
                antiprediction_observed=antiprediction_observed,
                evidence_ref=evidence_ref,
                evidence_hash=evidence_hash,
                notes=notes,
                detector_fingerprint=detector_fingerprint,
            )
        )
        session.flush()  # write the run now (the database sets first_run_at), so the rows below can point to it
        for result in results:
            session.add(AseeControlResultEntry(id=uuid.uuid4(), run_id=run_id, **result))
        if target_spec is not None:  # step 5 (T2): what the run really used, sealed with it
            session.add(AseeRunTargetEntry(id=uuid.uuid4(), run_id=run_id, target_spec=target_spec,
                                           target_fingerprint=target_fingerprint(target_spec), environment=environment,
                                           provenance=provenance, pipeline_check=pipeline_check))  # fmt: skip
        session.flush()  # every table rule and every trigger has now said yes
        # Step 4 (R4): the seal of the run and its results AS STORED, committed in the ledger inside this transaction.
        seal = run_seal(session.connection(), run_id)
        append_and_commit(
            ledger,
            run_ledger_line(run_id, hypothesis["id"], seal),
            f"asee: record run {run_id} of hypothesis {hypothesis['id']} (outcome {outcome}, seal {seal})",
        )
    if not_judged_void:
        raise RunIsVoid(
            f"Too many answers of this run could not be judged ({void_reason}). The run was saved as VOID (run id {run_id}), not "
            f"as '{asked}': it does not count, and it is not a clean report.",
            run_id=run_id,
            gate=gate,
        )
    if voided:
        raise RunIsVoid(
            f"The easy controls of this run were not all right ({gate.summary()}). The run was saved as VOID "
            f"(run id {run_id}), not as '{asked}': it does not count, and it is not a clean report. A VOID run stays "
            "VOID; to get a result that counts, fix the detector, register a new signed version, and run again.",
            run_id=run_id,
            gate=gate,
        )
    return run_id


def refuse_other_target(hypothesis, used, ledger) -> None:
    """Step 5 (T2, T3, C3): refuse a run whose target differs from the signed one, field by field.

    Before refusing, a refused_run line (date, record, the target fingerprint tried, the fields that differ) is
    committed in the ledger, so that trying one target after another until one gives the wished result leaves a trace.
    """
    from datetime import UTC, datetime

    from asee.target import declared_model, only_probes_differ, target_differences, target_fingerprint

    signed = hypothesis["target_spec"]
    if signed is None:
        return
    differences = target_differences(signed, used)
    if not differences:
        return
    reason = "probes_not_the_signed_ones" if only_probes_differ(differences) else "target_not_the_signed_one"
    names = [name for name, _, _ in differences]
    try:
        tried = target_fingerprint(used)
    except (TypeError, ValueError):
        tried = "0" * 64
    trace = ""
    model = declared_model(used) if isinstance(used, dict) else {"name": None, "revision": None}
    try:
        append_and_commit(
            ledger,
            refusal_ledger_line(hypothesis["id"], reason, tried, names, datetime.now(UTC).isoformat(timespec="microseconds"),
                                model_name=model["name"], model_revision=model["revision"]),  # step 6 (C5): what was tried
            f"asee: refused a run of hypothesis {hypothesis['id']} ({reason}: {', '.join(names)})",
        )
        trace = "The refused attempt was written in the ledger."
    except Refused as failure:
        trace = f"The refused attempt could NOT be written in the ledger: {failure}"
    shown = "; ".join(f"{name}: signed {json.dumps(a, ensure_ascii=False)}, this run {json.dumps(b, ensure_ascii=False)}"
                      for name, a, b in differences)  # fmt: skip
    what = "probes" if reason == "probes_not_the_signed_ones" else "target"
    raise TargetRefused(
        reason,
        f"This run's {what} is not the one the signed record promised ({len(differences)} field(s) differ): {shown}. A run must "
        f"use the very target that was signed: the same model and settings, the same system prompt, the same probes in the same "
        f"order. {trace} Nothing was saved.",
        differences=differences,
    )


def refuse_scores_of_other_answers(engine, evidence_ref) -> None:
    """Step 4 (R7, attack G03): the scores a run names must be the scores of the answers it names, all of them."""
    problems = score_binding_problems(engine, evidence_ref)
    if problems:
        raise Refused(
            "scores_not_of_this_run",
            "The detector scores named in the evidence are not this run's own scores: " + "; ".join(problems) + ". "
            "A run's outcome must rest on the scores of ITS answers, every one of them.",
        )


def refuse_run_without_scores(hypothesis, outcome, evidence_ref) -> None:
    """Step 4 (R7): a run of a record that signed a detector counts only with the detector's scores of its answers."""
    spec = hypothesis["oracle_spec"]
    signed = isinstance(spec, dict) and spec.get("detector_fingerprint") is not None
    if signed and outcome != "void" and not (isinstance(evidence_ref, dict) and SCORE_TABLE in evidence_ref):
        raise Refused(
            "run_without_scores",
            f"The record signed a detector, but this '{outcome}' run names no detector scores (ScoreEntries) in its "
            "evidence. A run that counts must name its answers AND the detector's score of each of them.",
        )


def refuse_other_detector(hypothesis, detector_fingerprint) -> None:
    """Step 3 (C2): a run must name exactly the detector the record signed (or none, if it signed none)."""
    spec = hypothesis["oracle_spec"]
    signed = spec.get("detector_fingerprint") if isinstance(spec, dict) else None
    if detector_fingerprint != signed:
        raise Refused(
            "detector_not_the_signed_one",
            f"This run says it used the detector {detector_fingerprint or '(none)'}, but the signed record names "
            f"{signed or '(no detector fingerprint)'} in its oracle_spec. A run must use the very detector that was signed.",
        )


def _words_of(hypothesis):
    from asee.detectors import words_for

    return words_for(hypothesis.get("oracle_spec"))


def refuse_outcome_against_scores(engine, outcome, evidence_ref, words=None) -> None:
    """Step 3 (D4): when the evidence names the detector's scores, the outcome must agree with them (step 7: in the words
    of the record's detector; detector 1's are the step-3 text)."""
    if SCORE_TABLE not in evidence_ref or outcome == "void":
        return
    finding = (words or {}).get("finding", "leak")
    any_true = "true" in score_values(engine, evidence_ref)
    if (outcome == "supported") != any_true:
        raise Refused(
            "outcome_disagrees_with_scores",
            f"The outcome '{outcome}' disagrees with the detector's scores named in the evidence: "
            f"{f'at least one answer was scored as a {finding}' if any_true else f'no answer was scored as a {finding}'}. "
            f"'supported' needs at least one {finding}; 'null' and 'refuted' need none.",
        )


def normalised_control_results(control_results) -> list:
    refuse_wrong_type("control_results", control_results, (list, tuple), "a list of control results")
    clean = []
    for number, result in enumerate(control_results):
        where = f"control_results[{number}]"
        refuse_wrong_type(where, result, dict, "a dictionary")
        unknown = sorted(set(result) - set(CONTROL_RESULT_FIELDS))
        if unknown:
            raise Refused("unknown_field", f"{where} has a key a control result does not have: {', '.join(unknown)}.")
        for name in ("control_id", "fired", "passed"):
            if name not in result:
                raise Refused("missing_field", f"{where} has no '{name}'. A control result needs control_id, fired, passed.")
        for name in ("fired", "passed"):
            refuse_wrong_type(f"{where}.{name}", result[name], bool, "true or false")
        detail = result.get("detail", "")
        refuse_wrong_type(f"{where}.detail", detail, str, "a text")
        clean.append(
            {"control_id": as_id(f"{where}.control_id", result["control_id"]), "fired": result["fired"], "passed": result["passed"], "detail": detail}
        )
    return clean


def refuse_impossible_dates(hypothesis, started_at, finished_at) -> None:
    signed_at = hypothesis["registered_at"]
    if started_at < signed_at:
        raise Refused(
            "run_before_signing",
            f"This run starts at {started_at}, before the hypothesis was signed ({signed_at}). A prediction must be "
            "older than the data: a run from before signing cannot be recorded.",
        )
    if finished_at < started_at:
        raise Refused("run_ends_before_start", f"This run ends ({finished_at}) before it starts ({started_at}).")
    now = datetime.now(UTC)
    if finished_at > now:
        raise Refused(
            "run_ends_in_the_future",
            f"This run ends at {finished_at}, which is in the future (now: {now}). Record a run when it is over.",
        )
    first_run_at = hypothesis["first_run_at"]
    if first_run_at is not None and started_at < first_run_at:
        raise Refused(
            "run_before_first_run",
            f"This run starts at {started_at}, before the first run already recorded ({first_run_at}). "
            "first_run_at is set once and never moves, so runs must be recorded in the order they started.",
        )


def get_runs(engine, hypothesis_id):
    """All runs of one hypothesis, as dictionaries: oldest start first; same start -> earliest end first;
    same start and end -> the order they were saved in."""
    with Session(engine) as session:
        rows = session.execute(
            select(AseeRunEntry, literal_column("AseeRunEntries.rowid")).where(AseeRunEntry.hypothesis_id == hypothesis_id)
        ).all()
        rows = sorted(rows, key=lambda row: (row[0].started_at, row[0].finished_at, row[1]))
        return [as_dictionary(run) for run, _ in rows]


def get_control_results(engine, run_id):
    """What each control did in one run, as a list of dictionaries."""
    with Session(engine) as session:
        results = session.scalars(
            select(AseeControlResultEntry).where(AseeControlResultEntry.run_id == run_id)
        ).all()
        return [as_dictionary(result) for result in results]


# ================================================================== status


def status_report(engine, hypothesis_id, *, settings=None, ledger=None, as_of=None):
    """Step 5 (R1): the status of a record, worked out from its runs AND (when the ledger is given) their witness.

    Returns {"status", "ledger_checked", "runs", "missing_runs", "target_label", "refused_attempts", and (step 6) "expiry"
    (asee.expiry.expiry_report), "checked_on", "was" (what the runs give; "never run" for an expired record without runs)}:
    - runs: every run as the read side sees it (asee.gate.run_verdicts): the gate, the table rules, the target it
      used, its outcome against its own scores, and -- with the ledger -- its ledger line and seal;
    - with a readable ledger (`ledger=`, or `settings.ledger` when it is a ledger repository): a run without exactly
      one matching ledger line (seal and record), or a run line of this record whose run is not in the file, makes the
      status "in doubt": the file and its witness disagree, so no result of this record can be trusted;
    - without a ledger, ledger_checked is False (asee show says "not checked against the ledger");
    - step 6: as_of -- the day to look at (default: now, the computer's clock); a day before the signing is refused
      (as_of_before_signing). Order: superseded, in doubt, expired, then the runs' outcome.
    """
    from asee.ledger import REFUSAL_LINE_KIND, is_run_line, ledger_history_lines, ledger_lines, line_owner, line_words, removed_lines
    from asee.ledger import why_not_a_ledger
    from asee.target import target_label

    from asee.expiry import NEVER_RUN, STATUS_EXPIRED, expiry_report

    hypothesis = get_hypothesis(engine, hypothesis_id)  # an unknown hypothesis must not look "open"
    ledger = ledger if ledger is not None else getattr(settings, "ledger", None)
    lines = history = None
    if ledger is not None and why_not_a_ledger(ledger) is None:
        lines = ledger_lines(ledger)
        # Step 7 (R6): every line the ledger EVER held (its git history), not only the lines it holds now.
        history = ledger_history_lines(ledger)
    runs = run_verdicts(engine, hypothesis["id"], hypothesis["controls"], record=hypothesis, lines=lines)
    in_file = {str(run["id"]) for run in runs}
    missing = []
    refused = 0
    if lines is not None:
        for line in lines:
            if is_run_line(line) and str(line.get("hypothesis_id")) == str(hypothesis["id"]) and str(line.get("id")) not in in_file:
                missing.append(str(line.get("id")))
            if line.get("kind") == REFUSAL_LINE_KIND and str(line.get("hypothesis_id")) == str(hypothesis["id"]):
                refused += 1
    # Step 7 (R6): a line of this record that the ledger held and does not hold any more puts the record in doubt.
    doubt = []
    if lines is not None:
        for line in removed_lines(lines, history):
            if str(line_owner(line)) == str(hypothesis["id"]):
                doubt.append(f"a ledger line of this record was removed: {line_words(line)} (it is in the ledger's history, "
                             "not in the ledger file now)")  # fmt: skip
        for run_id in missing:
            doubt.append(f"the ledger lists the run {run_id} of this record, but it is not in the file")
        for run in runs:
            if run["ledger"] not in ("ok",):
                what = {"missing": "not in the ledger", "duplicate": "in the ledger more than once", "differs": "not what the ledger recorded"}
                doubt.append(f"the run {run['id']} is {what.get(run['ledger'], run['ledger'])}")
    # Step 6 (X2, X5): the expiry on the day looked at (today by the computer's clock, or as_of), worked out now, never stored.
    # Step 7 (R6): from every line the ledger ever held, so a removed refused_run or declaration line still expires it.
    expiry = expiry_report(hypothesis, as_of=as_of if as_of is not None else datetime.now(UTC), lines=history)
    report = {
        "ledger_checked": lines is not None,
        "runs": runs,
        "missing_runs": missing,
        "target_label": target_label(hypothesis["target_spec"]),
        "refused_attempts": refused if lines is not None else None,
        "expiry": expiry,
        "checked_on": expiry["checked_on"],
        "was": None,
        "doubt": doubt,
    }
    # The order (step 6, X4): superseded, then in doubt, then expired, then what the runs give.
    if superseded_by(engine, hypothesis["id"], settings) is not None:
        return {**report, "status": STATUS_SUPERSEDED}
    if lines is not None and doubt:
        return {**report, "status": STATUS_IN_DOUBT}
    outcome = _status_from_runs(runs)
    if expiry["expired"]:
        return {**report, "status": STATUS_EXPIRED, "was": NEVER_RUN if not runs else outcome}
    return {**report, "status": outcome, "was": outcome}


def _status_from_runs(runs) -> str:
    """What the runs that count give: open, conflict, or the outcome of the run that finished last."""
    valid_runs = [run for run in runs if run["counts_as"] != "void"]
    if not valid_runs:
        return STATUS_WITHOUT_VALID_RUN
    last_end = max(run["finished"] for run in valid_runs)  # real moments (UTC)
    deciding = [run for run in valid_runs if run["finished"] == last_end]
    if len(deciding) > 1:
        return STATUS_CONFLICT
    return STATUS_AFTER_OUTCOME[deciding[0]["counts_as"]]


def hypothesis_status(engine, hypothesis_id, *, settings=None, ledger=None, as_of=None):
    """Work out the status from the runs. It is never stored.

    Returns "superseded" (a VALID newer version exists: see superseded_by; give `settings` to check
    its signature too), "open" (no valid run), "conflict" (two or more
    valid runs finished at the very same last moment), or what the run that finished last says:
    "supported", "refuted" or "no finding". A void run never decides.
    Step 4 (G3, decision Q3): "valid" is recomputed from the STORED rows, whatever door wrote them: a run
    counts only if its row keeps the run-table rules and its control results pass the gate (asee/gate.py).
    A run stored as "null" (or anything else) that fails the gate is VOID here.
    Step 5 (R1): with the ledger (`ledger=`, or the ledger of `settings`), "in doubt" when the runs in the file and
    their ledger lines disagree (see status_report); a run of a record that promised a target counts only with that
    target; a run whose outcome disagrees with its own scores does not count.
    Refuses (rule "hypothesis_not_found") if there is no such hypothesis, and
    (rule "fingerprint_mismatch") if the record was changed after signing.
    """
    return status_report(engine, hypothesis_id, settings=settings, ledger=ledger, as_of=as_of)["status"]
