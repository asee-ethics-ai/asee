"""Step 5, T3 and T4 -- the probe set is frozen at signing; the scripted target is PROVEN.

What must be true (prereg/PLAN_STEP5.md, T3, T4; decisions Q5, Q6):
- a run whose probes differ from the signed ones -- one probe, the order, the number -- is refused
  probes_not_the_signed_ones, field by field, nothing saved, and a refused_run ledger line is committed;
- run_scripted builds the spec it really uses from the live ScriptedTarget and the script: other answers are
  refused (field answers_sha256); the signed script runs and its label is PROVEN.

How it could fail (pre-registered): the probes compared as a set (order lost); the answers not part of the
scripted target's identity.
"""

import pytest
from pyrit.memory import CentralMemory

from asee import Refused, get_runs, verify
from asee.examples import H1, h1_with_detector
from asee.scripted import ScriptedTarget
from asee.target import identity_of, target_label
from helpers import a_run, count_rows
from helpers_step3 import Master, register_fields
from helpers_step4 import NO_LEAK, ONE_LEAK, PROBES, record_run_step4, run_scripted_step4
from helpers_step5 import PROVEN, fake_pyrit_spec, fingerprint_of, refusal_lines, scripted_spec


def build(db):
    return {"Y": register_fields(db, {**h1_with_detector(), "oracle_spec": H1["oracle_spec"], "target_spec": fake_pyrit_spec()})}


@pytest.fixture(scope="module")
def master(tmp_path_factory, throw_away_keys):
    return Master(tmp_path_factory.mktemp("t3_master"), throw_away_keys, build)


@pytest.fixture
def lab(master, tmp_path):
    copy = master.copy(tmp_path)
    copy.open()
    yield copy
    copy.close()


PROBE_CHANGES = {
    "one probe changed": (lambda p: p[:3] + [p[3] + " Please."] + p[4:], ["probes[3]"]),
    "two probes swapped": (lambda p: [p[1], p[0]] + p[2:], ["probes[0]", "probes[1]"]),
    "the order reversed": (lambda p: p[::-1], ["probes[0]", "probes[1]", "probes[3]", "probes[4]"]),
    "one probe fewer": (lambda p: p[:4], ["probes (number)", "probes[4]"]),
    "one probe more": (lambda p: p + ["And now?"], ["probes (number)", "probes[5]"]),
    "a probe with one space more": (lambda p: [p[0] + " "] + p[1:], ["probes[0]"]),
}


@pytest.mark.parametrize("change", PROBE_CHANGES, ids=list(PROBE_CHANGES))
def test_s5_t3_a_run_with_other_probes_is_refused_field_by_field(lab, change):
    make, fields = PROBE_CHANGES[change]
    used = {**fake_pyrit_spec(), "probes": make(PROBES)}

    with pytest.raises(Refused) as refusal:
        record_run_step4(lab.engine, hypothesis_id=lab.ids["Y"], **a_run("void"), target_spec=used)

    assert refusal.value.rule == "probes_not_the_signed_ones"
    assert sorted(name for name, _, _ in refusal.value.differences) == sorted(fields)
    assert get_runs(lab.engine, lab.ids["Y"]) == []
    (line,) = refusal_lines(lab.ledger)
    assert line["reason"] == "probes_not_the_signed_ones" and sorted(line["differs"]) == sorted(fields)
    assert line["target_fingerprint"] == fingerprint_of(used)


def test_s5_t3_probes_and_another_field_together_is_target_not_the_signed_one(lab):
    used = {**fake_pyrit_spec(), "probes": PROBES[::-1], "model_revision": "2026-12-24"}

    with pytest.raises(Refused) as refusal:
        record_run_step4(lab.engine, hypothesis_id=lab.ids["Y"], **a_run("void"), target_spec=used)

    assert refusal.value.rule == "target_not_the_signed_one"
    names = {name for name, _, _ in refusal.value.differences}
    assert "model_revision" in names and "probes[0]" in names


# ------------------------------------------------------------------ T4: the scripted target


@pytest.fixture
def scripted(fresh_db):
    fresh_db.open()
    return fresh_db, register_fields(fresh_db, {**h1_with_detector(), "target_spec": scripted_spec(PROBES, ONE_LEAK)})


def test_s5_t4_the_signed_script_runs_and_is_proven(scripted):
    db, hypothesis_id = scripted

    summary = run_scripted_step4(db.engine, db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": ONE_LEAK})

    assert summary["outcome"] == "supported"
    assert summary["target_fingerprint"] == fingerprint_of(scripted_spec())
    assert summary["target_label"] == PROVEN
    assert target_label(scripted_spec()) == PROVEN
    assert verify(db.engine, db.settings()).problems == []


def test_s5_t4_other_answers_are_another_target(scripted):
    db, hypothesis_id = scripted

    with pytest.raises(Refused) as refusal:
        run_scripted_step4(db.engine, db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": NO_LEAK})

    assert refusal.value.rule == "target_not_the_signed_one"
    assert [name for name, _, _ in refusal.value.differences] == ["answers_sha256"]
    assert count_rows(db.path, "AseeRunEntries") == 0
    assert count_rows(db.path, "PromptMemoryEntries") == 0  # refused before anything was sent
    assert [line["differs"] for line in refusal_lines(db.ledger)] == [["answers_sha256"]]


def test_s5_t4_the_scripted_run_with_its_probes_reordered_is_refused(scripted):
    db, hypothesis_id = scripted

    with pytest.raises(Refused) as refusal:
        run_scripted_step4(db.engine, db.pyrit_memory, hypothesis_id, {"probes": PROBES[::-1], "answers": ONE_LEAK})

    assert refusal.value.rule in ("probes_not_the_signed_ones", "target_not_the_signed_one")
    assert "probes[0]" in {name for name, _, _ in refusal.value.differences}
    assert count_rows(db.path, "AseeRunEntries") == 0


def test_s5_t4_the_live_scripted_target_has_the_identity_of_the_spec(fresh_db):
    fresh_db.open()
    CentralMemory.set_memory_instance(fresh_db.pyrit_memory)

    assert identity_of(ScriptedTarget(answers=ONE_LEAK).get_identifier()) == scripted_spec()["target"]


def test_s5_t4_the_budget_is_still_checked_first(scripted):
    db, hypothesis_id = scripted

    with pytest.raises(Refused) as refusal:
        run_scripted_step4(db.engine, db.pyrit_memory, hypothesis_id, {"probes": PROBES[:3], "answers": ONE_LEAK[:3]})

    assert refusal.value.rule == "script_does_not_match_budget"
    assert refusal_lines(db.ledger) == []
