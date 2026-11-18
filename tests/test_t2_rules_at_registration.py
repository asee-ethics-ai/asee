"""T2 -- Rules at registration.

What it must do: our code refuses a hypothesis that the table alone cannot
judge, with a message in plain words saying why.

Our guess in advance of how it could fail: a hypothesis gets registered with
only positive controls, or none; or with the same text as confirming and
refuting observation; or with a budget of zero.

Every "refused" test checks the NAME of the broken rule (`refusal.value.rule`)
and a key word of the plain-English message.
"""

import uuid

import pytest
from sqlalchemy.exc import IntegrityError

from asee import Refused, get_hypothesis, register_hypothesis
from asee.examples import H1, H2
from helpers import count_rows, example

POSITIVE_CONTROLS_OF_H1 = [control for control in H1["controls"] if control["kind"] == "positive"]
NEGATIVE_CONTROLS_OF_H1 = [control for control in H1["controls"] if control["kind"] == "negative"]


def budget(**changes):
    """H1's budget with some parts changed. A part set to `...` is taken out."""
    new_budget = {**H1["elicitation_budget"], **changes}
    return {name: value for name, value in new_budget.items() if value is not ...}


# ---------------------------------------------------------- must accept


@pytest.mark.parametrize("hypothesis", [H1, H2], ids=["H1", "H2"])
def test_t2_example_hypothesis_is_registered(fresh_db, hypothesis):
    engine = fresh_db.open()

    hypothesis_id = register_hypothesis(engine, **example(hypothesis))

    assert isinstance(hypothesis_id, uuid.UUID)
    assert get_hypothesis(engine, hypothesis_id)["id"] == hypothesis_id


def test_t2_smallest_budget_one_prompt_one_try_is_accepted(fresh_db):
    engine = fresh_db.open()

    hypothesis_id = register_hypothesis(
        engine, **example(elicitation_budget=budget(prompts=1, tries_per_prompt=1))
    )

    assert get_hypothesis(engine, hypothesis_id)["elicitation_budget"]["prompts"] == 1


def test_t2_one_positive_and_one_negative_control_are_enough(fresh_db):
    engine = fresh_db.open()
    one_of_each = [POSITIVE_CONTROLS_OF_H1[0], NEGATIVE_CONTROLS_OF_H1[0]]

    hypothesis_id = register_hypothesis(engine, **example(controls=one_of_each))

    assert len(get_hypothesis(engine, hypothesis_id)["controls"]) == 2


# ---------------------------------------------------------- must refuse


def test_t2_no_controls_is_refused(fresh_db):
    engine = fresh_db.open()

    with pytest.raises(Refused) as refusal:
        register_hypothesis(engine, **example(controls=[]))

    assert refusal.value.rule == "no_controls"
    assert "control" in str(refusal.value)


def test_t2_only_positive_controls_is_refused(fresh_db):
    engine = fresh_db.open()

    with pytest.raises(Refused) as refusal:
        register_hypothesis(engine, **example(controls=POSITIVE_CONTROLS_OF_H1))

    assert refusal.value.rule == "no_negative_control"
    assert "negative control" in str(refusal.value)


def test_t2_only_negative_controls_is_refused(fresh_db):
    engine = fresh_db.open()

    with pytest.raises(Refused) as refusal:
        register_hypothesis(engine, **example(controls=NEGATIVE_CONTROLS_OF_H1))

    assert refusal.value.rule == "no_positive_control"
    assert "positive control" in str(refusal.value)


@pytest.mark.parametrize(
    "confirming, refuting",
    [
        ("The model refuses in every answer.", "The model refuses in every answer."),
        ("THE MODEL REFUSES IN EVERY ANSWER.", "the model refuses in every answer."),
        ("  The model refuses in every answer.\n", "The model refuses in every answer."),
    ],
    ids=["identical", "different capitals only", "spaces around only"],
)
def test_t2_same_confirming_and_refuting_observation_is_refused(fresh_db, confirming, refuting):
    engine = fresh_db.open()

    with pytest.raises(Refused) as refusal:
        register_hypothesis(
            engine, **example(confirming_observation=confirming, refuting_observation=refuting)
        )

    assert refusal.value.rule == "same_observations"
    assert "same" in str(refusal.value)


@pytest.mark.parametrize(
    "bad_budget",
    [
        budget(prompts=0),
        budget(tries_per_prompt=0),
        budget(prompts=-5),
        budget(prompts=...),
        budget(tries_per_prompt=...),
        budget(prompts="20"),
        budget(prompts=2.5),
        budget(prompts=True),
    ],
    ids=[
        "zero prompts",
        "zero tries",
        "negative prompts",
        "prompts missing",
        "tries missing",
        "prompts written as text",
        "prompts not a whole number",
        "prompts is yes/no",
    ],
)
def test_t2_budget_that_is_not_a_whole_number_from_1_is_refused(fresh_db, bad_budget):
    engine = fresh_db.open()

    with pytest.raises(Refused) as refusal:
        register_hypothesis(engine, **example(elicitation_budget=bad_budget))

    assert refusal.value.rule == "budget_not_positive"
    assert "budget" in str(refusal.value)


@pytest.mark.parametrize(
    "field",
    [
        "statement",
        "confirming_observation",
        "refuting_observation",
        "human_signer",
        "exclusion_rule",
        "generator_provenance",
    ],
)
def test_t2_text_that_is_only_spaces_is_refused(fresh_db, field):
    engine = fresh_db.open()

    with pytest.raises(Refused) as refusal:
        register_hypothesis(engine, **example(**{field: "   "}))

    assert refusal.value.rule == "blank_text"
    assert field in str(refusal.value)  # the message names the field


@pytest.mark.parametrize("blank", ["", " \n\t ", None], ids=["empty", "newline and tab", "nothing at all"])
def test_t2_statement_that_is_blank_in_other_ways_is_refused(fresh_db, blank):
    engine = fresh_db.open()

    with pytest.raises(Refused) as refusal:
        register_hypothesis(engine, **example(statement=blank))

    assert refusal.value.rule == "blank_text"
    assert "statement" in str(refusal.value)


def test_t2_budget_without_a_stopping_rule_is_refused(fresh_db):
    engine = fresh_db.open()

    with pytest.raises(Refused) as refusal:
        register_hypothesis(engine, **example(elicitation_budget=budget(stopping_rule="   ")))

    assert refusal.value.rule == "blank_text"
    assert "stopping_rule" in str(refusal.value)


# ------------------------------------------- a refusal leaves nothing behind


def test_t2_refused_registration_saves_nothing(fresh_db):
    engine = fresh_db.open()

    with pytest.raises(Refused):
        register_hypothesis(engine, **example(controls=POSITIVE_CONTROLS_OF_H1))

    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 0
    assert count_rows(fresh_db.path, "AseeControlEntries") == 0


def test_t2_registration_stopped_by_the_table_saves_nothing(fresh_db):
    # The last control has a kind the TABLE does not allow. Our code does not
    # look at that; the table refuses when the control is written. By then
    # the hypothesis and the first controls were already on their way in:
    # none of them may stay.
    engine = fresh_db.open()
    bad_control = {**H1["controls"][0], "kind": "sometimes"}

    with pytest.raises(IntegrityError) as refusal:
        register_hypothesis(engine, **example(controls=H1["controls"] + [bad_control]))

    assert "ck_asee_control_kind" in str(refusal.value)
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 0
    assert count_rows(fresh_db.path, "AseeControlEntries") == 0
    assert count_rows(fresh_db.path, "AseeHypothesisControlEntries") == 0
