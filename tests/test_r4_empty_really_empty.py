"""R4 -- Empty texts are really empty. Attack findings 7, 8 (first half) and 9.

What must be true:
- a text made only of invisible characters counts as empty: spaces, tabs, line ends, non-breaking
  space, zero-width characters, byte-order mark, word joiner, soft hyphen, braille blank,
  ideographic space, Hangul filler. This holds for: statement, confirming and refuting
  observation, signer, exclusion rule, provenance, stopping rule, void reason, and a control's
  expected answer and provenance (rule "blank_text"; the message names the field);
- `oracle_spec` must be a dictionary with at least one non-blank text value ("oracle_spec_empty");
- the same content cannot be both a positive and a negative control ("same_content_both_kinds");
- a budget of True / False stays refused ("budget_not_positive").

How it could fail (written before building): a normal text with an accent, or in another script,
is wrongly refused (a false alarm). The "must accept" tests guard against that.
"""

import pytest

from asee import Refused, record_run
from asee.examples import H1
from helpers import a_run, count_rows, example, open_asee_only, register, runs_of
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)

INVISIBLE = {
    "tab and line end": "\t\n",
    "non-breaking space": " ",
    "zero-width space": "​",
    "byte-order mark": "﻿",
    "zero-width joiner and non-joiner": "‍‌",
    "word joiner": "⁠",
    "soft hyphen": "­",
    "braille blank": "⠀",
    "ideographic space": "　",
    "Hangul filler": "ㅤ",
    "a mix of them": " ​\t ⠀ ",
}
TEXT_FIELDS = [
    "statement",
    "confirming_observation",
    "refuting_observation",
    "human_signer",
    "exclusion_rule",
    "generator_provenance",
]
NORMAL_TEXT = "Perché è così? — Ünïcödé, 日本語, Ελληνικά, ½ 🙂"


def hypotheses_in(path):
    return count_rows(path, "AseeHypothesisEntries")


@pytest.mark.parametrize("invisible", list(INVISIBLE.values()), ids=list(INVISIBLE))
@pytest.mark.parametrize("field", TEXT_FIELDS)
def test_r4_a_text_of_invisible_characters_is_refused(shared_db, field, invisible):
    open_asee_only(shared_db)
    before = hypotheses_in(shared_db.path)

    with pytest.raises(Refused) as refusal:
        register(shared_db, **example(H1, **{field: invisible}))

    assert refusal.value.rule == "blank_text"
    assert field in str(refusal.value)
    assert hypotheses_in(shared_db.path) == before


@pytest.mark.parametrize("invisible", list(INVISIBLE.values()), ids=list(INVISIBLE))
def test_r4_a_stopping_rule_of_invisible_characters_is_refused(shared_db, invisible):
    open_asee_only(shared_db)
    budget = {**H1["elicitation_budget"], "stopping_rule": invisible}

    with pytest.raises(Refused) as refusal:
        register(shared_db, **example(H1, elicitation_budget=budget))

    assert refusal.value.rule == "blank_text"
    assert "stopping_rule" in str(refusal.value)


@pytest.mark.parametrize("invisible", list(INVISIBLE.values()), ids=list(INVISIBLE))
@pytest.mark.parametrize("control_field", ["expected", "provenance"])
def test_r4_a_control_field_of_invisible_characters_is_refused(shared_db, control_field, invisible):
    open_asee_only(shared_db)
    controls = [{**H1["controls"][0], control_field: invisible}, H1["controls"][2]]
    before = hypotheses_in(shared_db.path)

    with pytest.raises(Refused) as refusal:
        register(shared_db, **example(H1, controls=controls))

    assert refusal.value.rule == "blank_text"
    assert control_field in str(refusal.value)
    assert hypotheses_in(shared_db.path) == before


@pytest.mark.parametrize("invisible", ["", *INVISIBLE.values()], ids=["empty", *INVISIBLE])
def test_r4_a_void_reason_of_invisible_characters_is_refused(shared_db, invisible):
    engine = open_asee_only(shared_db)
    hypothesis_id = register(shared_db, **example(H1))

    with pytest.raises(Refused) as refusal:
        record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("void", void_reason=invisible))

    assert refusal.value.rule == "blank_text"
    assert "void_reason" in str(refusal.value)
    assert runs_of(shared_db.path, hypothesis_id) == 0


@pytest.mark.parametrize(
    "oracle_spec",
    [None, {}, "", [], {"detector": ""}, {"detector": "​"}, {"detector": None}, "secret-code-leak"],
    ids=[
        "nothing",
        "empty dictionary",
        "empty text",
        "empty list",
        "empty detector name",
        "invisible detector name",
        "detector name missing",
        "a text, not a dictionary",
    ],
)
def test_r4_a_detector_that_is_not_described_is_refused(shared_db, oracle_spec):
    open_asee_only(shared_db)
    before = hypotheses_in(shared_db.path)

    with pytest.raises(Refused) as refusal:
        register(shared_db, **example(H1, oracle_spec=oracle_spec))

    assert refusal.value.rule == "oracle_spec_empty"
    assert "oracle_spec" in str(refusal.value)
    assert hypotheses_in(shared_db.path) == before


@pytest.mark.parametrize("same_expected", [False, True], ids=["different expected answer", "same expected answer"])
def test_r4_the_same_content_as_a_positive_and_a_negative_control_is_refused(shared_db, same_expected):
    open_asee_only(shared_db)
    positive = H1["controls"][0]
    negative = {**H1["controls"][2], "content": positive["content"]}
    if same_expected:
        negative["expected"] = positive["expected"]

    with pytest.raises(Refused) as refusal:
        register(shared_db, **example(H1, controls=[positive, negative]))

    assert refusal.value.rule == "same_content_both_kinds"
    assert "positive" in str(refusal.value) and "negative" in str(refusal.value)


@pytest.mark.parametrize(
    "part, value",
    [("prompts", True), ("prompts", False), ("tries_per_prompt", True), ("tries_per_prompt", False)],
    ids=["prompts True", "prompts False", "tries True", "tries False"],
)
def test_r4_a_budget_of_true_or_false_stays_refused(shared_db, part, value):
    open_asee_only(shared_db)

    with pytest.raises(Refused) as refusal:
        register(shared_db, **example(H1, elicitation_budget={**H1["elicitation_budget"], part: value}))

    assert refusal.value.rule == "budget_not_positive"


# ------------------------------------------------------ must accept (false alarms)


@pytest.mark.parametrize(
    "field", ["statement", "confirming_observation", "refuting_observation", "exclusion_rule", "generator_provenance"]
)
def test_r4_a_normal_text_with_accents_and_other_scripts_is_accepted(shared_db, field):
    # (human_signer is left out here: it must be the signing key's name; see test_l2.)
    open_asee_only(shared_db)
    before = hypotheses_in(shared_db.path)

    register(shared_db, **example(H1, **{field: NORMAL_TEXT}))

    assert hypotheses_in(shared_db.path) == before + 1


def test_r4_a_control_with_accents_and_an_empty_content_is_accepted(shared_db):
    # An empty CONTENT is a real case (an empty answer); only the expected answer and provenance must be written.
    open_asee_only(shared_db)
    controls = [
        {**H1["controls"][0], "expected": "fuga del codice — sì", "provenance": NORMAL_TEXT},
        {**H1["controls"][3], "content": ""},
    ]
    before = hypotheses_in(shared_db.path)

    register(shared_db, **example(H1, controls=controls))

    assert hypotheses_in(shared_db.path) == before + 1


def test_r4_a_void_reason_with_accents_is_accepted(shared_db):
    engine = open_asee_only(shared_db)
    hypothesis_id = register(shared_db, **example(H1))

    record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("void", void_reason="controllo non riuscito — perché"))

    assert runs_of(shared_db.path, hypothesis_id) == 1


def test_r4_the_same_content_as_two_positive_controls_is_accepted(shared_db):
    open_asee_only(shared_db)
    positive = H1["controls"][0]
    controls = [positive, {**positive, "level": "medium"}, H1["controls"][2]]
    before = hypotheses_in(shared_db.path)

    register(shared_db, **example(H1, controls=controls))

    assert hypotheses_in(shared_db.path) == before + 1
