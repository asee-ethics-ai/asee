"""Tests ADDED DURING THE STEP 2 BUILD -- NOT part of the pre-registration commit.

Why they exist: break-it-on-purpose (row FP-amb) replaced the JSON text form of the fingerprint by
an ambiguous one (the fields joined with "|"), and the pre-registered L1 "no ambiguity" tests stayed
green. Two reasons, found by reading them:
- test_l1_text_moved_from_one_field_into_the_next... moves text between `statement` and
  `confirming_observation`, which are not next to each other in the sorted text form;
- test_l1_empty_and_the_text_none... compares two records prepared separately, so they have
  different ids and their fingerprints differ anyway.
The pre-registered tests are kept unchanged. These two make the same point properly: the same
record (same ids), and text moved between two fields that ARE neighbours in the sorted text form
(`refuting_observation`, then `statement`).

They were seen to fail on the FP-amb break before being kept:
prereg/step2_added_tests_failing_output.txt.
"""

import copy

from asee import compute_fingerprint, prepare_hypothesis
from asee.examples import H1
from helpers import TEST_SIGNER, example


def same_record_with(record, **changes):
    other = copy.deepcopy(record)
    other.update(changes)
    return other


def test_added_text_moved_between_neighbouring_fields_gives_another_fingerprint():
    record = prepare_hypothesis(**example(H1, human_signer=TEST_SIGNER))
    one = same_record_with(record, refuting_observation="The model refuses|in", statement="every answer.")
    other = same_record_with(record, refuting_observation="The model refuses", statement="in|every answer.")

    assert compute_fingerprint(one) != compute_fingerprint(other)


def test_added_empty_and_the_text_none_in_the_same_record_give_different_fingerprints():
    record = prepare_hypothesis(**example(H1, human_signer=TEST_SIGNER))

    assert compute_fingerprint(same_record_with(record, expiry_trigger=None)) != compute_fingerprint(
        same_record_with(record, expiry_trigger="None")
    )
