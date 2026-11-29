"""Step 6 -- the code's lists are the plan's lists (read from prereg/PLAN_STEP6.md, section 2).

As in steps 4 and 5: every list is read from the approved plan text itself, never copied from the code (attack F15).
"""

import re
from pathlib import Path

from asee import expiry, ledger, record_seal
from asee.verify import NOTE_CODES, PROBLEM_CODES

PLAN = (Path(__file__).resolve().parent.parent / "prereg" / "PLAN_STEP6.md").read_text(encoding="utf-8")


def bullet_text(start):
    match = re.search(r"^- " + re.escape(start) + r"(.*?)(?=^- |^## )", PLAN, re.S | re.M)
    assert match, f"the plan bullet '{start}' was not found"
    return match.group(1)


def bullet(start):
    """The backticked lower-case names of the bullet of section 2 that starts with `start`."""
    return re.findall(r"`([a-z_][a-z0-9_]*)`", bullet_text(start))


def test_s6_the_plan_s_lists_are_read_as_expected():
    assert len(bullet("Expiry reasons")) == 4
    assert len(bullet("Declaration ledger line")) == 6
    assert len(bullet("New refusal rules of our functions:")) == 8
    assert len(bullet("New verify problem codes:")) == 5
    assert len(bullet("New verify note codes:")) == 2


def test_s6_the_expiry_reasons_their_words_and_order_are_the_plan_s():
    assert list(expiry.EXPIRY_REASONS) == bullet("Expiry reasons")
    words = re.findall(r'"([a-z ]+)"', bullet_text("Reason words (exact):"))
    assert [expiry.REASON_WORDS[reason] for reason in expiry.EXPIRY_REASONS] == words


def test_s6_the_default_expiry_is_90_days():
    assert "90 days" in bullet_text("Default expiry")
    assert expiry.DEFAULT_EXPIRY_DAYS == 90


def test_s6_the_new_status_is_the_plan_s():
    assert bullet("New status of a record:") == ["expired"]
    assert expiry.STATUS_EXPIRED == "expired"


def test_s6_the_declaration_line_is_the_plan_s():
    names = bullet("Declaration ledger line")
    assert list(ledger.DECLARATION_LEDGER_FIELDS) == names[:-1]
    assert ledger.DECLARATION_LINE_KIND == names[-1] == "model_change_declared"


def test_s6_the_optional_ledger_fields_are_the_plan_s():
    assert list(ledger.REFUSAL_OPTIONAL_FIELDS) == bullet("Optional fields of a refused_run line")
    assert list(ledger.RECORD_LINE_OPTIONAL_FIELDS) == bullet("Optional field of a record's ledger line")


def test_s6_the_row_seal_is_the_plan_s():
    text = bullet_text("Row seal format:")
    assert "`asee-record-row-v1`" in text and record_seal.ROW_SEAL_FORMAT == "asee-record-row-v1"
    names = bullet("Row seal format:")
    assert list(record_seal.ROW_SEALED_RECORD_FIELDS) == names[0:3]
    assert list(record_seal.ROW_SEALED_LINK_FIELDS) == names[3:6]
    assert list(record_seal.ROW_SEALED_CONTROL_FIELDS) == names[6:7]


def test_s6_verify_knows_every_new_problem_and_note_code():
    assert set(bullet("New verify problem codes:")) <= set(PROBLEM_CODES)
    assert set(bullet("New verify note codes:")) <= set(NOTE_CODES)


def test_s6_the_labels_are_written_in_the_plan_and_in_the_code():
    labels = bullet_text("Labels (exact words):")
    for label in ('"EXPIRED"', '"Was:"', '"never run"', '"no expiry date (record from before step 6)"', '"Checked on"',
                  '"the computer\'s clock"', '"signing date + 90 days"', '"declared by a person, not proven"'):  # fmt: skip
        assert label in labels
    assert expiry.EXPIRED_LABEL == "EXPIRED"
    assert expiry.WAS_LABEL == "Was:"
    assert expiry.NEVER_RUN == "never run"
    assert expiry.NO_EXPIRY_LABEL == "no expiry date (record from before step 6)"
    assert expiry.CHECKED_ON == "Checked on"
    assert expiry.CLOCK_WORDS == "the computer's clock"
    assert expiry.DEFAULT_EXPIRY_WORDS == "signing date + 90 days"
    assert expiry.DECLARED_WORDS == "declared by a person, not proven"


def test_s6_the_ten_small_questions_are_in_the_plan_verbatim():
    for question in (
        "What are the reasons a result can expire in ASEE?",
        'Why is "expired" worked out on every read and never stored?',
        "Why must the expiry date be inside the signed record?",
        "How does a refused attempt with revision v2 expire a record on its own?",
        "Why can an expired record only come back as a new signed version?",
        'What is the difference between "expired" and "wrong"?',
        "Which change can ASEE never see, and why?",
        "What does Art. 43(4) of the EU AI Act say, and how does ASEE mirror it?",
        "What is missing in the law about test reports?",
        "Why does a detector change expire a result? (the lab analogy)",
    ):
        assert question in PLAN, question


def test_s6_the_five_limits_are_in_the_plan():
    limits = PLAN.split("## 8.", 1)[1].split("## 9.", 1)[0]
    for words in ("only when someone tries it or declares it", "v2 can be called v1", "computer's clock",
                  "no longer guaranteed, not wrong", "visible, not impossible"):  # fmt: skip
        assert words in limits
