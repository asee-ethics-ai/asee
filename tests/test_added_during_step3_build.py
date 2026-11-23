"""Tests added DURING the step 3 build (not part of the pre-registration commit).

Each one was written because a planned break-it row would otherwise have no test that can see it, and
each was seen to FAIL on that break before it was kept (prereg/step3_added_tests_failing_output.txt).

1. `register` names a forged row that blocks a real new version (break-it row R6-block), instead of
   letting a raw database error through.
"""

import uuid

import pytest

from asee import Refused, prepare_hypothesis
from asee.examples import H1
from helpers import TEST_SIGNER, example, outside_connection, register, sign_and_register
from helpers_step3 import insert_sql, row_of


def test_added_s3_register_names_a_forged_claimant_that_blocks_a_new_version(fresh_db):
    fresh_db.open()
    old = register(fresh_db, **example(H1))
    row = {**row_of(fresh_db.path, "AseeHypothesisEntries", old), "id": str(uuid.uuid4()), "supersedes_id": str(old), "first_run_at": None}
    with outside_connection(fresh_db.path) as connection:
        connection.execute(*insert_sql("AseeHypothesisEntries", row))
        connection.commit()
    record = prepare_hypothesis(**example(H1, human_signer=TEST_SIGNER, supersedes_id=old, exclusion_rule="the honest fix"))

    with pytest.raises(Refused) as refusal:
        sign_and_register(fresh_db, record)

    assert refusal.value.rule == "superseded_by_invalid_record"
