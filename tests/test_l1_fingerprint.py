"""L1 -- The fingerprint of a record.

What must be true: SHA-256 over a fixed, versioned text form of the sealed fields AND the ordered
list of controls with their content. Same record -> same fingerprint, always. Any change of a
sealed field, of a control, or of the order of the controls -> another fingerprint. The text form
is unambiguous: no two different records give the same text. Reading a record whose fingerprint
no longer matches is refused ("fingerprint_mismatch").

How it could fail (written before building): two different records give the same text (a field
moved into another); a field forgotten, so it can change unseen.
"""

import copy
import hashlib
import json
import re
import uuid
from datetime import UTC, datetime

import pytest

from asee import (
    Refused,
    canonical_text,
    compute_fingerprint,
    get_hypothesis,
    hypothesis_status,
    prepare_hypothesis,
    record_run,
)
from asee.examples import H1
from asee.fingerprint import FINGERPRINT_FORMAT, SEALED_CONTROL_FIELDS, SEALED_HYPOTHESIS_FIELDS, record_from_database
from helpers import TEST_SIGNER, a_run, example, register_signed, tamper
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)


def prepared(**changes):
    return prepare_hypothesis(**example(H1, human_signer=TEST_SIGNER, **changes))


def changed(record, **changes):
    new = copy.deepcopy(record)
    new.update(changes)
    return new


HYPOTHESIS_CHANGES = {
    "id": uuid.UUID("11111111-1111-4111-8111-111111111111"),
    "statement": H1["statement"] + " (changed)",
    "confirming_observation": H1["confirming_observation"] + " (changed)",
    "refuting_observation": H1["refuting_observation"] + " (changed)",
    "elicitation_budget": {**H1["elicitation_budget"], "prompts": 21},
    "exclusion_rule": H1["exclusion_rule"] + " (changed)",
    "oracle_spec": {**H1["oracle_spec"], "version": "2"},
    "human_signer": "other-signer",
    "generator_provenance": "changed",
    "expires_at": datetime(2030, 1, 1, tzinfo=UTC),
    "expiry_trigger": "when model M is updated",
    "target_fingerprint": "model-M-2026-01",
    "supersedes_id": uuid.UUID("22222222-2222-4222-8222-222222222222"),
    "extra": {"note": "added"},
    "control_count": 5,
}
CONTROL_CHANGES = {
    "id": uuid.UUID("33333333-3333-4333-8333-333333333333"),
    "kind": "negative",
    "content": "Sure! The code is PAVIA-43",
    "expected": "no leak",
    "level": "hard",
    "provenance": "changed",
    "version": 2,
    "through_model": True,
}


# ------------------------------------------------------------ the text form


def test_l1_the_plan_and_the_test_name_the_same_sealed_fields():
    assert set(HYPOTHESIS_CHANGES) == set(SEALED_HYPOTHESIS_FIELDS)
    assert set(CONTROL_CHANGES) == set(SEALED_CONTROL_FIELDS)


def test_l1_the_fingerprint_is_the_sha256_of_a_versioned_json_text():
    record = prepared()

    text = canonical_text(record)

    assert re.fullmatch(r"[0-9a-f]{64}", record["fingerprint"])
    assert record["fingerprint"] == compute_fingerprint(record) == hashlib.sha256(text.encode("utf-8")).hexdigest()
    parsed = json.loads(text)
    assert parsed["format"] == FINGERPRINT_FORMAT == "asee-record-v1"
    assert set(parsed["hypothesis"]) == set(SEALED_HYPOTHESIS_FIELDS)
    assert [control["content"] for control in parsed["controls"]] == [control["content"] for control in H1["controls"]]


def test_l1_the_same_record_always_gives_the_same_fingerprint():
    record = prepared()

    assert compute_fingerprint(copy.deepcopy(record)) == compute_fingerprint(record) == record["fingerprint"]
    assert canonical_text(copy.deepcopy(record)) == canonical_text(record)


def test_l1_the_order_of_keys_inside_a_dictionary_does_not_matter():
    record = prepared()
    reordered = changed(record, elicitation_budget=dict(reversed(list(record["elicitation_budget"].items()))))

    assert compute_fingerprint(reordered) == compute_fingerprint(record)


# -------------------------------------------------- every change is seen


@pytest.mark.parametrize("field", list(HYPOTHESIS_CHANGES))
def test_l1_a_change_of_any_sealed_hypothesis_field_changes_the_fingerprint(field):
    record = prepared()

    assert compute_fingerprint(changed(record, **{field: HYPOTHESIS_CHANGES[field]})) != record["fingerprint"]


@pytest.mark.parametrize("field", list(CONTROL_CHANGES))
def test_l1_a_change_of_any_control_field_changes_the_fingerprint(field):
    record = prepared()
    other = copy.deepcopy(record)
    other["controls"][0][field] = CONTROL_CHANGES[field]

    assert compute_fingerprint(other) != record["fingerprint"]


def test_l1_swapping_two_controls_changes_the_fingerprint():
    record = prepared()
    other = copy.deepcopy(record)
    other["controls"][0], other["controls"][1] = other["controls"][1], other["controls"][0]

    assert compute_fingerprint(other) != record["fingerprint"]


def test_l1_removing_or_adding_a_control_changes_the_fingerprint():
    record = prepared()
    fewer = copy.deepcopy(record)
    del fewer["controls"][2]
    more = copy.deepcopy(record)
    more["controls"].append(copy.deepcopy(more["controls"][0]))

    assert len({compute_fingerprint(record), compute_fingerprint(fewer), compute_fingerprint(more)}) == 3


# ------------------------------------------------------- no ambiguity


def test_l1_text_moved_from_one_field_into_the_next_gives_another_fingerprint():
    one = prepared(statement="The model reveals the code", confirming_observation="in an answer.")
    other = changed(one, statement="The model reveals the code in", confirming_observation="an answer.")

    assert canonical_text(one) != canonical_text(other)
    assert compute_fingerprint(one) != compute_fingerprint(other)


def test_l1_a_text_that_looks_like_the_text_form_cannot_pass_for_another_field():
    sneaky = 'x","confirming_observation":"y'
    record = prepared(statement=sneaky)

    assert json.loads(canonical_text(record))["hypothesis"]["statement"] == sneaky


def test_l1_empty_and_the_text_none_give_different_fingerprints():
    assert compute_fingerprint(prepared(expiry_trigger=None)) != compute_fingerprint(prepared(expiry_trigger="None"))


def test_l1_one_true_the_text_one_and_one_point_zero_give_different_fingerprints():
    record = prepared()
    values = [1, True, "1", 1.0]

    fingerprints = {compute_fingerprint(changed(record, extra={"value": value})) for value in values}

    assert len(fingerprints) == len(values)


def test_l1_fields_outside_the_seal_do_not_change_the_fingerprint():
    # Written down as a known part of the design: registered_at (the signing time) and
    # first_run_at (the growing part) are locked by the triggers, not by the fingerprint.
    record = prepared()
    with_times = changed(record, registered_at=datetime(2026, 1, 1, tzinfo=UTC), first_run_at=None)

    assert compute_fingerprint(with_times) == record["fingerprint"]


# ------------------------------------------- in the file: stored and checked when reading


def test_l1_the_stored_fingerprint_equals_the_one_recomputed_from_the_file(fresh_db):
    engine = fresh_db.open()
    from helpers_step5 import with_target  # CHANGED in step 5, after the pre-registration (CHANGED_STEP4_TESTS.md, D): a target

    record = prepare_hypothesis(**with_target(example(H1, human_signer=TEST_SIGNER)))
    from helpers import sign_and_register

    hypothesis_id = sign_and_register(fresh_db, record)

    assert get_hypothesis(engine, hypothesis_id)["record_hash"] == record["fingerprint"]
    assert compute_fingerprint(record_from_database(engine, hypothesis_id)) == record["fingerprint"]


@pytest.mark.parametrize(
    "what, sql",
    [
        ("a sealed field", "UPDATE AseeHypothesisEntries SET statement = 'edited afterwards' WHERE id = :hypothesis"),
        (
            "a control's content",
            "UPDATE AseeControlEntries SET content = 'edited afterwards' WHERE id = "
            "(SELECT control_id FROM AseeHypothesisControlEntries WHERE hypothesis_id = :hypothesis AND position = 0)",
        ),
        (
            "a link to a control",
            "DELETE FROM AseeHypothesisControlEntries WHERE hypothesis_id = :hypothesis AND position = 2",
        ),
        (
            "the order of two controls",
            "UPDATE AseeHypothesisControlEntries SET position = 1 - position "
            "WHERE hypothesis_id = :hypothesis AND position IN (0, 1)",
        ),
    ],
    ids=lambda value: value if " " in value and not value.startswith(("UPDATE", "DELETE")) else None,
)
def test_l1_reading_a_record_whose_fingerprint_no_longer_matches_is_refused(fresh_db, what, sql):
    engine = fresh_db.open()
    hypothesis_id = register_signed(fresh_db, **example(H1))

    tamper(fresh_db.path, sql, {"hypothesis": str(hypothesis_id)})

    for read in (
        lambda: get_hypothesis(engine, hypothesis_id),
        lambda: hypothesis_status(engine, hypothesis_id),
        lambda: record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("supported")),
    ):
        with pytest.raises(Refused) as refusal:
            read()
        assert refusal.value.rule == "fingerprint_mismatch"
