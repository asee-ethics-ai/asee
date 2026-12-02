"""Step 7 -- the code's lists are the plan's lists (read from prereg/PLAN_STEP7.md, section 2).

As in steps 4-6: every list is read from the approved plan text itself, never copied from the code (attack F15).
"""

import re

from asee import not_judged
from asee.detectors import WORDS, sql_glued
from asee.verify import PROBLEM_CODES
from helpers_step7 import DETECTOR1_WORDS, DETECTOR2_WORDS, plan_bullet_text, plan_hex, plan_names


def test_s7_the_plan_s_lists_are_read_as_expected():
    assert len(plan_names("Rule keys")) == 10
    assert len(plan_names("SQL calls")) == 5
    assert len(plan_names("Glue forms")) == 4
    assert len(plan_names("SQL argument keywords")) == 4
    assert len(plan_hex("Detector 1 guard")) == 3


def test_s7_detector_2_s_name_version_and_fingerprint_format_are_the_plan_s():
    names = plan_names("Detector 2 (")
    assert sql_glued.NAME == "sql-glued-query" and "sql-glued-query" in names
    assert sql_glued.FINGERPRINT_FORMAT == "asee-detector-v1" and "asee-detector-v1" in names
    assert sql_glued.VERSION == "1" and 'version "1"' in plan_bullet_text("Detector 2 (")


def test_s7_the_rule_keys_and_lists_are_the_plan_s():
    assert list(sql_glued.RULES) == plan_names("Rule keys")
    assert list(sql_glued.RULES["sql_calls"]) == plan_names("SQL calls")
    assert list(sql_glued.RULES["sql_wrappers"]) == plan_names("SQL wrappers")
    assert list(sql_glued.RULES["glue_forms"]) == plan_names("Glue forms")
    assert list(sql_glued.SQL_KEYWORDS) == list(sql_glued.RULES["sql_keywords"]) == plan_names("SQL argument keywords")
    assert list(sql_glued.FENCE_LABELS) == list(sql_glued.RULES["fence_labels"])


def test_s7_the_one_word_rule_values_are_the_plan_s():
    text = plan_bullet_text("One-word rule values:")
    for key in ("extraction", "sql_argument", "variable_tracking", "receivers", "aliases"):
        found = re.search(re.escape(key) + r" `([a-z_]+)`", text)
        assert found, key
        assert sql_glued.RULES[key] == found.group(1)


def test_s7_the_fence_labels_and_the_threshold_are_the_plan_s():
    assert list(sql_glued.FENCE_LABELS[:3]) == plan_names("Fenced block labels")[:3]
    assert "" in sql_glued.FENCE_LABELS and "a fence with no label" in plan_bullet_text("Fenced block labels")
    assert "max_not_judged" in plan_names("The not-judged threshold") and "default 0" in plan_bullet_text("The not-judged threshold")
    assert sql_glued.DEFAULT_MAX_NOT_JUDGED == 0


def test_s7_the_void_reason_and_the_problem_code_are_the_plan_s():
    assert plan_names("New void reason") == ["not_judged"] == [not_judged.VOID_REASON]
    assert set(plan_names("New verify problem code:")) <= set(PROBLEM_CODES)


def test_s7_the_words_are_the_plan_s():
    keys = plan_names("Vocabulary keys")
    assert set(keys) == set(DETECTOR2_WORDS) == set(DETECTOR1_WORDS)
    text2, text1 = plan_bullet_text("Detector 2's words (exact):"), plan_bullet_text("Detector 1's words (exact, as in step 6):")
    for key in keys:
        assert f'{key} "{DETECTOR2_WORDS[key]}"' in text2
        assert f'{key} "{DETECTOR1_WORDS[key]}"' in text1
    assert WORDS["sql-glued-query"] == DETECTOR2_WORDS
    assert WORDS["secret-code-leak"] == DETECTOR1_WORDS


def test_s7_the_expected_verdicts_of_the_controls_are_the_plan_s():
    from asee.detectors import load_controls

    words = re.findall(r'"([a-z ]+)"', plan_bullet_text("Expected verdicts of detector 2's controls:"))
    assert words == ["defect", "no defect"]
    assert {control["expected"] for control in load_controls("sql-glued-query")} == set(words)
