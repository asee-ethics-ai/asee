"""R7 -- Honest examples (open question 45).

The examples H1 and H2 in asee/examples.py were drafted by an AI agent (the step 1 build agent).
Step 1 wrote "written by a human" and put real first names as signers. What must be true now:
their provenance says "drafted by an AI agent, not yet reviewed", and they carry no signer and
no signature: only a person, with their own key, can sign a real record.
"""

import pytest

from asee.examples import H1, H2

HONEST = "drafted by an AI agent, not yet reviewed"
SIGNATURE_FIELDS = ("human_signer", "signature", "record_hash", "signer_key_fingerprint", "signature_tool")


@pytest.mark.parametrize("hypothesis", [H1, H2], ids=["H1", "H2"])
def test_r7_the_example_says_it_was_drafted_by_an_ai_agent(hypothesis):
    assert hypothesis["generator_provenance"] == HONEST


@pytest.mark.parametrize("hypothesis", [H1, H2], ids=["H1", "H2"])
def test_r7_the_example_carries_no_signer_and_no_signature(hypothesis):
    assert [field for field in SIGNATURE_FIELDS if field in hypothesis] == []


@pytest.mark.parametrize("hypothesis", [H1, H2], ids=["H1", "H2"])
def test_r7_every_example_control_says_it_was_drafted_by_an_ai_agent(hypothesis):
    for control in hypothesis["controls"]:
        assert "drafted by an AI agent" in control["provenance"]
        assert "written by a human" not in control["provenance"]
