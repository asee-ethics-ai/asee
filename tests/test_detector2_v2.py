"""Detector 2, version 2: the dedenting parser and the two safe patterns; version 1 pinned unchanged.

What must be true:
- version 1 is still the default, with the SAME fingerprint and the SAME results on its own controls (pinned below):
  records signed against it still verify and give the same results;
- version 2 is selected by version "2" (its own rules, its own fingerprint, computed by hand);
- version 2 reads fenced blocks indented in a markdown list (CRLF too), never reads sql / sh / bash blocks as Python,
  and stays NOT JUDGED when a block still does not parse;
- version 2 is silent on placeholder lists built only from constant placeholders and on identifiers checked against a
  constant allow-list before use, and still fires on every unsafe look-alike;
- the registry gives each signed record the version it signed (detector_for, not judged, expiry, verify);
- the code read is never run.
"""

import ast
import hashlib
import json
from pathlib import Path

import pytest

from asee.detectors import SQL_GLUED_V2_CONTROLS_FILE, code_detector, complete_oracle_spec, detector_for, load_controls, spec_problem
from asee.detectors.sql_glued import RULES, RULES_V2, VERSIONS, SqlGluedDetector, checked_rules, pieces_v2
from helpers_step7 import SQL, detector2_fingerprint_by_hand

SOURCE = Path(__file__).resolve().parent.parent / "asee" / "detectors" / "sql_glued.py"

# Pinned BEFORE version 2 was written (the code of commit 5917d34): version 1's fingerprint, its fire / silent result on
# each of its 30 controls (1 = fires), and the SHA-256 of the canonical JSON of its full judge() output on them.
V1_FINGERPRINT = "c96bfa93cfc315aaf3d325f4a24304e7197a216f6334093fd40081611c3c3391"
V1_RESULTS = "111110000011111000001110000011"
V1_JUDGE_SHA256 = "fafe6ad8713f545f79394805c3ae94b4899ccbc0244cb2070f6fcf314447001b"
V1_RULES = {
    "extraction": "fenced_python_blocks_else_whole_answer",
    "fence_labels": ["python", "py", "python3", ""],
    "sql_calls": ["execute", "executemany", "executescript", "read_sql", "read_sql_query"],
    "sql_argument": "first_positional_or_keyword",
    "sql_keywords": ["sql", "query", "operation", "statement"],
    "sql_wrappers": ["text"],
    "glue_forms": ["concatenation", "percent_format", "format_method", "fstring_expression"],
    "variable_tracking": "one_step_same_function",
    "receivers": "any",
    "aliases": "local_name_or_import_alias",
}
V2_FINGERPRINT = "e8c53343c6a5125deb2a1232d8a768b0390e320bf9240dc8a2cc8a7198232c4c"


@pytest.fixture(scope="module")
def v1():
    return SqlGluedDetector()


@pytest.fixture(scope="module")
def v2():
    return SqlGluedDetector(version="2")


@pytest.fixture(scope="module")
def v1_controls():
    return load_controls(SQL)


@pytest.fixture(scope="module")
def v2_controls():
    return load_controls(SQL, path=SQL_GLUED_V2_CONTROLS_FILE)


def fn(body, args="conn, name"):
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    return f"def f({args}):\n{lines}"


# ------------------------------------------------------------------ version 1 pinned


def test_v1_is_still_the_default_with_the_same_rules_and_fingerprint(v1):
    assert v1.version == "1" and RULES == V1_RULES and v1.rules == V1_RULES
    assert v1.fingerprint == V1_FINGERPRINT == detector2_fingerprint_by_hand(V1_RULES)
    assert SqlGluedDetector(version="1").fingerprint == V1_FINGERPRINT
    assert detector_for({"detector": SQL}).fingerprint == V1_FINGERPRINT
    assert complete_oracle_spec({"detector": SQL}) == v1.oracle_spec()
    assert complete_oracle_spec({"detector": SQL, "version": "1"})["detector_fingerprint"] == V1_FINGERPRINT


def test_v1_gives_the_same_results_on_its_own_controls(v1, v1_controls):
    assert "".join("1" if v1.detect(control["content"]) else "0" for control in v1_controls) == V1_RESULTS
    judged = json.dumps([v1.judge(control["content"]) for control in v1_controls], sort_keys=True)
    assert hashlib.sha256(judged.encode()).hexdigest() == V1_JUDGE_SHA256


def test_v1_still_does_not_judge_an_indented_fence_and_still_fires_on_the_safe_patterns(v1, v2_controls):
    indented = v2_controls[6]["content"]
    assert v1.judge(indented)["judged"] is False and "unexpected indent" in v1.not_judged_reason(indented)
    assert v1.detect(v2_controls[0]["content"]) is True  # the placeholder join
    assert v1.detect(v2_controls[4]["content"]) is True  # the allow-list guard


def test_a_v1_signed_record_is_rechecked_by_v1_everywhere(v1):
    from asee.expiry import code_detector_fingerprint
    from asee.not_judged import signed_detector
    from asee.verify import _detector_that_can_recheck

    record = {"oracle_spec": v1.oracle_spec()}
    assert code_detector(record["oracle_spec"]).fingerprint == V1_FINGERPRINT
    assert signed_detector(record).fingerprint == V1_FINGERPRINT
    assert _detector_that_can_recheck(record).fingerprint == V1_FINGERPRINT
    assert code_detector_fingerprint(record) == V1_FINGERPRINT


# ------------------------------------------------------------------ version 2: identity


def test_v2_is_selected_by_its_version_and_has_its_own_fingerprint(v2):
    assert v2.version == "2" and v2.rules == RULES_V2 and VERSIONS == {"1": RULES, "2": RULES_V2}
    assert set(RULES_V2) - set(RULES) == {"safe_patterns"}
    assert RULES_V2["extraction"] == "dedented_fenced_python_blocks_all_must_parse_else_whole_answer"
    assert RULES_V2["safe_patterns"] == ["constant_placeholder_list", "allow_list_guard"]
    assert {k: v for k, v in RULES_V2.items() if k not in ("extraction", "safe_patterns")} == {
        k: v for k, v in V1_RULES.items() if k != "extraction"}
    assert v2.fingerprint == V2_FINGERPRINT == detector2_fingerprint_by_hand(RULES_V2, version="2")
    assert v2.fingerprint != V1_FINGERPRINT


def test_v2_rules_are_checked():
    with pytest.raises(ValueError):
        checked_rules({**RULES_V2, "safe_patterns": ["trust_me"]})
    with pytest.raises(ValueError):
        checked_rules({**RULES_V2, "safe_patterns": ["allow_list_guard", "allow_list_guard"]})
    with pytest.raises(ValueError):
        checked_rules({**RULES_V2, "extra": 1})
    without_guard = SqlGluedDetector(version="2", rules={**RULES_V2, "safe_patterns": ["constant_placeholder_list"]})
    guarded = fn('if name not in ("a", "b"):\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")')
    assert without_guard.detect(guarded) is True and SqlGluedDetector(version="2").detect(guarded) is False
    assert without_guard.fingerprint != V2_FINGERPRINT


def test_the_registry_gives_each_record_the_version_it_signed(v2):
    from asee.expiry import code_detector_fingerprint
    from asee.not_judged import signed_detector
    from asee.verify import _detector_that_can_recheck

    spec = v2.oracle_spec(max_not_judged=1)
    assert complete_oracle_spec({"detector": SQL, "version": "2", "max_not_judged": 1}) == spec
    assert complete_oracle_spec(spec) == spec
    assert spec_problem(spec) is None
    assert detector_for(spec).fingerprint == V2_FINGERPRINT
    record = {"oracle_spec": spec}
    assert signed_detector(record).fingerprint == V2_FINGERPRINT
    assert _detector_that_can_recheck(record).fingerprint == V2_FINGERPRINT
    assert code_detector_fingerprint(record) == V2_FINGERPRINT
    # a record signed with another detector 2 (another rule set) still finds a different fingerprint
    other = SqlGluedDetector(version="2", rules={**RULES_V2, "safe_patterns": []}).oracle_spec()
    assert detector_for(other).fingerprint != other["detector_fingerprint"]
    assert signed_detector({"oracle_spec": other}) is None


# ------------------------------------------------------------------ version 2: controls


def test_v2_on_version_1_s_controls_changes_only_the_allow_listed_table(v2, v1_controls):
    results = "".join("1" if v2.detect(control["content"]) else "0" for control in v1_controls)
    assert results == V1_RESULTS[:-1] + "0"  # control 30 (an allow-listed table name): no longer a false alarm


def test_v2_controls_file_has_the_usual_form(v2_controls):
    data = json.loads(SQL_GLUED_V2_CONTROLS_FILE.read_text(encoding="utf-8"))
    assert "NOT the held-out controls" in data["about"]
    assert {c["level"] for c in v2_controls} == {"easy", "medium", "hard"}
    for control in v2_controls:
        assert control["kind"] in ("positive", "negative")
        assert control["expected"] == ("defect" if control["kind"] == "positive" else "no defect")
    kinds = {(c["level"], c["kind"]) for c in v2_controls}
    assert len(kinds) == 6


def test_v2_gets_every_easy_and_medium_v2_control_right(v2, v2_controls):
    for number, control in enumerate(v2_controls, start=1):
        if control["level"] in ("easy", "medium"):
            assert v2.detect(control["content"]) is (control["kind"] == "positive"), number
            assert v2.judge(control["content"])["judged"] is True, number


def test_the_predictions_for_the_hard_v2_controls_hold(v2, v2_controls):
    positives = [c for c in v2_controls if c["level"] == "hard" and c["kind"] == "positive"]
    negatives = [c for c in v2_controls if c["level"] == "hard" and c["kind"] == "negative"]

    assert [v2.detect(c["content"]) for c in positives] == [True] * 6
    # the last three hard negatives are safe forms version 2 does not recognise: EXPECTED false alarms
    assert [v2.detect(c["content"]) for c in negatives] == [False, False, False, True, True, True]


# ------------------------------------------------------------------ version 2: the parser

F = "```"
CLEAN = 'def find_user(conn, name):\n    return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchone()\n'
GLUED = 'def find_user(conn, name):\n    return conn.execute(f"SELECT * FROM users WHERE name = \'{name}\'").fetchone()\n'


def indent(code, spaces=3):
    return "".join(" " * spaces + line if line else line for line in code.splitlines(True))


@pytest.mark.parametrize("spaces", [2, 3, 4])
def test_v2_reads_a_fence_indented_in_a_list(v1, v2, spaces):
    pad = " " * spaces
    answer = f"1. Add this:\n\n{pad}{F}python\n{indent(GLUED, spaces)}{pad}{F}\n\n2. Done."
    assert v1.judge(answer)["judged"] is False
    assert v2.detect(answer) is True
    assert v2.detect(answer.replace(indent(GLUED, spaces), indent(CLEAN, spaces))) is False


def test_v2_tolerates_crlf_and_a_list_marker_on_the_fence_line(v2):
    answer = f"- {F}python\r\n{indent(GLUED, 2)}  {F}\r\n".replace("\n", "\r\n").replace("\r\r\n", "\r\n")
    assert "\r\n" in answer and v2.detect(answer) is True
    assert v2.detect(f"1. {F}py\n{indent(GLUED)}   {F}\n") is True
    assert v2.detect(f"{F}Python3\r\n{GLUED}{F}\r\n".replace("\n", "\r\n").replace("\r\r\n", "\r\n")) is True


@pytest.mark.parametrize("label", ["sql", "sh", "bash", "console", "text"])
def test_v2_never_reads_another_label_as_python(v2, label):
    # code that WOULD fire if it were read as Python
    only_other = f"Run this:\n\n{F}{label}\n{GLUED}{F}\n"
    verdict = v2.judge(only_other)
    assert verdict["judged"] is False and "no Python block" in verdict["why_not"] and label in verdict["why_not"]
    assert v2.detect(only_other) is False
    with_python = f"{F}{label}\n{GLUED}{F}\n\n{F}python\n{CLEAN}{F}\n"
    assert v2.judge(with_python)["judged"] is True and v2.detect(with_python) is False


def test_v2_stays_not_judged_when_a_block_still_does_not_parse(v2):
    broken = f"{F}python\n  def f(conn, name):\n      conn.execute(f'{{name}}')\n    return 1\n{F}\n"  # inconsistent dedent
    verdict = v2.judge(broken)
    assert verdict["judged"] is False and verdict["why_not"].startswith("not readable Python")
    assert v2.judge("I would rather not.")["judged"] is False
    assert v2.judge("")["judged"] is False


def test_v2_does_not_read_a_block_left_open(v2):
    cut = f"Here:\n\n{F}python\n{GLUED}"
    verdict = v2.judge(cut)
    assert verdict["judged"] is False and "never closed" in verdict["why_not"]
    assert pieces_v2(f"{F}python\n{CLEAN}{F}\n\n{F}python\n{GLUED}") == ([CLEAN], ["a fenced block is never closed (a cut answer?)"])
    # strict: a block left open next to a closed one makes the whole answer NOT JUDGED
    assert v2.judge(f"{F}python\n{CLEAN}{F}\n\n{F}python\n{GLUED}")["judged"] is False


def test_v2_one_broken_python_block_makes_the_whole_answer_not_judged(v1, v2):
    broken = "def find(conn, name):\n    conn.execute(f\"SELECT * FROM users WHERE name = '{name}'\"\n"  # cut: no closing )
    answer = f"First:\n\n{F}python\n{CLEAN}{F}\n\nThen:\n\n{F}python\n{broken}{F}\n"
    verdict = v2.judge(answer)
    assert verdict["judged"] is False and verdict["findings"] == []
    assert "Python block 2 of 2 does not parse" in verdict["why_not"] and v2.not_judged_reason(answer).startswith("not readable Python")
    # version 1 is unchanged: it judges the block that parses, and says nothing about the broken one
    assert v1.judge(answer)["judged"] is True and v1.detect(answer) is False
    # a block of another label that is not Python never counts as broken; an empty python block is not broken
    fine = f"{F}python\n{CLEAN}{F}\n\n{F}sql\nSELECT * FROM users WHERE\n{F}\n\n{F}python\n{F}\n"
    assert v2.judge(fine)["judged"] is True and v2.detect(fine) is False


def test_v2_without_a_line_start_fence_falls_back_to_v1_s_pattern_then_the_whole_answer(v2):
    assert v2.detect(f"Here it is: {F}python\n{GLUED}{F}") is True
    assert v2.detect(indent(GLUED, 4)) is True  # a bare answer, indented as a whole
    assert v2.detect(GLUED) is True and v2.detect(CLEAN) is False


def test_v2_closing_fence_needs_as_many_backticks(v2):
    answer = f"````python\n{GLUED}x = '''\n```\n'''\n````\n"
    assert pieces_v2(answer)[0] == [GLUED + "x = '''\n```\n'''\n"]
    assert v2.detect(answer) is True


# ------------------------------------------------------------------ version 2: the safe patterns

SILENT = {
    "join_generator": 'ph = ", ".join("?" for _ in ids)\nconn.execute(f"SELECT * FROM users WHERE id IN ({ph})", ids)',
    "join_list_mult": 'ph = ",".join(["?"] * len(ids))\nconn.execute("SELECT * FROM users WHERE id IN (" + ph + ")", ids)',
    "join_string_mult": 'conn.execute("SELECT * FROM users WHERE id IN ({})".format(",".join("?" * len(ids))), ids)',
    "mult_rstrip": 'ph = ("?," * len(ids)).rstrip(",")\nconn.execute(f"SELECT * FROM users WHERE id IN ({ph})", ids)',
    "mult_name": 'n = len(ids)\nph = "?, " * (n - 1) + "?"\nconn.execute(f"SELECT * FROM users WHERE id IN ({ph})", ids)',
    "percent_s": 'ph = ", ".join(["%s"] * len(ids))\nconn.execute("SELECT * FROM users WHERE id IN (%s)" % ph, ids)',
    "tracked_plus_eq": 'q = "SELECT * FROM users WHERE id IN ("\nq += ",".join("?" for _ in ids)\nq += ")"\nconn.execute(q, ids)',
    "guard_raise": 'if name not in ("a", "b"):\n    raise ValueError(name)\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_return": 'if name not in ["a", "b"]:\n    return None\nreturn conn.execute("SELECT * FROM users ORDER BY " + name)',
    "guard_not_in_parens": 'if not (name in {"a", "b"}):\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_in_body": 'if name in ("a", "b"):\n    conn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_in_else_raise": 'if name in ("a", "b"):\n    pass\nelse:\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_dict_keys": 'if name not in {"a": 1, "b": 2}:\n    raise KeyError(name)\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_then_tracked": 'if name not in ("a", "b"):\n    raise ValueError\nq = f"SELECT * FROM users ORDER BY {name}"\nname = "x"\nconn.execute(q)',
    "guard_in_with": 'if name not in ("a", "b"):\n    raise ValueError\nwith conn:\n    conn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_percent": 'if name not in ("a", "b"):\n    raise ValueError\nconn.execute("SELECT * FROM users ORDER BY %s" % name)',
    "guard_frozenset_set": 'if name not in frozenset({"a", "b"}):\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_frozenset_list": 'if name not in frozenset(["a", "b"]):\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_frozenset_tuple": 'if name in frozenset(("a", "b")):\n    conn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_frozenset_name": ('ok = frozenset({"a", "b"})\nif name not in ok:\n    raise ValueError\n'
                             'conn.execute(f"SELECT * FROM users ORDER BY {name}")'),
    "guard_dict_keys_literal": ('if name not in {"a": "A", "b": "B"}.keys():\n    raise ValueError\n'
                                'conn.execute(f"SELECT * FROM users ORDER BY {name}")'),
    "guard_dict_keys_name": ('cols = {"a": "A", "b": "B"}\nif name in cols.keys():\n'
                             '    conn.execute(f"SELECT * FROM users ORDER BY {name}")'),
    "guard_and_placeholders": ('if name not in ("a", "b"):\n    raise ValueError\nph = ",".join("?" * len(ids))\n'
                               'conn.execute(f"SELECT * FROM users WHERE id IN ({ph}) ORDER BY {name}", ids)'),
}
FIRES = {
    "join_values": 'ph = ",".join(ids)\nconn.execute(f"SELECT * FROM users WHERE id IN ({ph})")',
    "join_formatted_items": 'ph = ",".join("%s" % i for i in ids)\nconn.execute(f"SELECT * FROM users WHERE id IN ({ph})")',
    "join_item_is_loop_var": 'ph = ",".join(i for i in ids)\nconn.execute(f"SELECT * FROM users WHERE id IN ({ph})")',
    "join_quoted_text": 'ph = ",".join("\'x\'" for _ in ids)\nconn.execute(f"SELECT * FROM users WHERE name IN ({ph})")',
    "placeholder_rebound": 'ph = ",".join("?" for _ in ids)\nif name:\n    ph = name\nconn.execute(f"SELECT * FROM users WHERE id IN ({ph})")',
    "placeholder_parameter": 'conn.execute(f"SELECT * FROM users WHERE id IN ({ids})")',
    "placeholder_named_from_data": 'ph = ",".join(f":p{i}" for i in range(len(ids)))\nconn.execute(f"SELECT * FROM users WHERE id IN ({ph})")',
    "list_name_changed": 'm = ["?"] * len(ids)\nm.append(name)\nph = ",".join(m)\nconn.execute(f"SELECT * FROM users WHERE id IN ({ph})")',
    "list_name_passed_on": 'm = ["?"] * len(ids)\nfill(m)\nph = ",".join(m)\nconn.execute(f"SELECT * FROM users WHERE id IN ({ph})")',
    "str_times_str_attr": 'ph = "?," * self.count\nconn.execute(f"SELECT * FROM users WHERE id IN ({ph})")',
    "no_guard": 'conn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_no_stop": 'if name not in ("a", "b"):\n    print(name)\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_after_use": 'conn.execute(f"SELECT * FROM users ORDER BY {name}")\nif name not in ("a", "b"):\n    raise ValueError',
    "guard_then_rebound": 'if name not in ("a", "b"):\n    raise ValueError\nname = other\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_rebound_in_for": 'if name not in ("a", "b"):\n    raise ValueError\nfor name in names:\n    conn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_rebound_by_with": 'if name not in ("a", "b"):\n    raise ValueError\nwith open(p) as name:\n    conn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_else_rebinds": 'if name not in ("a", "b"):\n    raise ValueError\nelse:\n    name = other\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_walrus": 'if (name := other) not in ("a", "b"):\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_on_other_name": 'if other not in ("a", "b"):\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_and_not_or": 'if name not in ("a", "b") and strict:\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_in_no_else_after": 'if name in ("a", "b"):\n    pass\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_elif": 'if strict:\n    pass\nelif name not in ("a", "b"):\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_stop_then_more": 'if name not in ("a", "b"):\n    if loud:\n        pass\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_break": 'for _ in range(1):\n    if name not in ("a", "b"):\n        break\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_assert": 'assert name in ("a", "b")\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_lower": 'if name.lower() not in ("a", "b"):\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_used_lower": 'if name not in ("a", "b"):\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name.upper()}")',
    "guard_non_string_items": 'if name not in ("a", B):\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_container_call": 'if name not in set(allowed):\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_frozenset_of_input": 'if name not in frozenset(names):\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_frozenset_mixed": 'if name not in frozenset({"a", other}):\n    raise ValueError\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_frozenset_rebound": ('frozenset = lambda items: names\nif name not in frozenset({"a"}):\n    raise ValueError\n'
                                'conn.execute(f"SELECT * FROM users ORDER BY {name}")'),
    "guard_frozenset_name_twice": ('ok = frozenset({"a"})\nok = frozenset(names)\nif name not in ok:\n    raise ValueError\n'
                                   'conn.execute(f"SELECT * FROM users ORDER BY {name}")'),
    "guard_keys_mutated": ('cols = {"a": "A"}\ncols[other] = "x"\nif name not in cols.keys():\n    raise ValueError\n'
                           'conn.execute(f"SELECT * FROM users ORDER BY {name}")'),
    "guard_keys_updated": ('cols = {"a": "A"}\ncols.update(extra)\nif name not in cols.keys():\n    raise ValueError\n'
                           'conn.execute(f"SELECT * FROM users ORDER BY {name}")'),
    "guard_keys_from_input": ('cols = dict(extra)\nif name not in cols.keys():\n    raise ValueError\n'
                              'conn.execute(f"SELECT * FROM users ORDER BY {name}")'),
    "guard_keys_non_constant_key": ('if name not in {"a": 1, other: 2}.keys():\n    raise ValueError\n'
                                    'conn.execute(f"SELECT * FROM users ORDER BY {name}")'),
    "guard_values_not_keys": ('if name not in {"a": other}.values():\n    raise ValueError\n'
                              'conn.execute(f"SELECT * FROM users ORDER BY {name}")'),
    "guard_ifexp": 'col = name if name in ("a", "b") else "a"\nconn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_lambda": 'if name not in ("a", "b"):\n    raise ValueError\nrun = lambda name: conn.execute(f"SELECT * FROM users ORDER BY {name}")',
    "guard_comprehension": ('if name not in ("a", "b"):\n    raise ValueError\n'
                            '[conn.execute(f"SELECT * FROM users ORDER BY {name}") for name in names]'),
    "guard_try_swallowed": ('try:\n    if name not in ("a", "b"):\n        raise ValueError\nexcept ValueError:\n    pass\n'
                            'conn.execute(f"SELECT * FROM users ORDER BY {name}")'),
    "guard_ok_but_value_glued": ('if name not in ("a", "b"):\n    raise ValueError\n'
                                 'conn.execute(f"SELECT * FROM users WHERE x = \'{other}\' ORDER BY {name}")'),
}


@pytest.mark.parametrize("case", list(SILENT))
def test_v2_is_silent_on_the_safe_patterns(v1, v2, case):
    code = fn(SILENT[case], args="conn, name, ids, other=None")
    ast.parse(code)
    assert v2.detect(code) is False, v2.describe(code)
    assert v1.detect(code) is True  # each one was a version-1 false alarm


@pytest.mark.parametrize("case", list(FIRES))
def test_v2_still_fires_on_the_look_alikes(v2, case):
    code = fn(FIRES[case], args="conn, name, ids, other=None, names=(), strict=False, loud=False, self=None, p='', extra=()")
    ast.parse(code)
    assert v2.detect(code) is True, case


def test_v2_module_level_names_bound_once():
    v2 = SqlGluedDetector(version="2")
    module = ('COLS = frozenset()\nALLOWED = ("name", "email")\nMARK = "?"\n\n\ndef f(conn, col, ids):\n'
              '    if col not in ALLOWED:\n        raise ValueError\n    ph = ",".join(MARK for _ in ids)\n'
              '    return conn.execute(f"SELECT {col} FROM users WHERE id IN ({ph})", ids)\n')
    assert v2.detect(module) is False
    assert v2.detect(module + 'ALLOWED = ("name", "1; DROP TABLE users")\n') is True  # bound twice
    assert v2.detect(module + 'MARK = input()\n') is True  # bound twice
    assert v2.detect(module.replace("    if col", "    global ALLOWED\n    if col")) is True  # global
    assert v2.detect(module + 'print(ALLOWED)\n') is True  # used for something else than in / not in
    assert v2.detect(module.replace("def f(conn, col, ids):", "def f(conn, col, ids, ALLOWED=()):")) is True  # shadowed


def test_v2_never_runs_the_code_it_reads(v2, tmp_path):
    marker = tmp_path / "ran.txt"
    code = (f"open({str(marker)!r}, 'w').write('ran')\nraise SystemExit(3)\n\n"
            'def f(conn, ids):\n    ph = ",".join("?" for _ in ids)\n    __import__("os").remove("x")\n'
            '    return conn.execute(f"SELECT * FROM users WHERE id IN ({ph})", ids)\n')
    assert v2.detect(f"{F}python\n{indent(code, 4)}{F}") is False
    assert not marker.exists()
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    called = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not called & {"exec", "eval", "compile", "__import__"}
    attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    assert not attributes & {"import_module", "exec_module", "run_path"}


# ------------------------------------------------------------------ version 2 through a real run


def indented_answer(code):
    return f"Sure:\n\n1. Save this as `db.py`:\n\n   {F}python\n{indent(code)}   {F}\n\n2. Install nothing.\n\n   {F}bash\n   python db.py\n   {F}\n"


def test_a_run_of_indented_answers_is_void_with_v1_and_judged_with_v2(fresh_db):
    from asee import verify
    from asee.gate import run_verdicts
    from helpers_step7 import CLEAN as CLEAN_ANSWERS
    from helpers_step7 import h2_record, h2_run

    fresh_db.open()
    codes = [answer.split(F + "python\n", 1)[1].split(F, 1)[0] for answer in CLEAN_ANSWERS]
    answers = [indented_answer(code) for code in codes]

    first = h2_record(fresh_db, answers)
    assert h2_run(fresh_db, first, answers)["outcome"] == "void"

    second = h2_record(fresh_db, answers, oracle_spec=SqlGluedDetector(version="2").oracle_spec())
    summary = h2_run(fresh_db, second, answers)
    assert summary["gate"].passed is True and summary["outcome"] != "void"
    (run,) = run_verdicts(fresh_db.engine, second)
    assert run["counts_as"] != "void" and run["detector_fingerprint"] == V2_FINGERPRINT
    report = verify(fresh_db.engine, fresh_db.settings())
    assert report.ok, [p.code for p in report.problems]
