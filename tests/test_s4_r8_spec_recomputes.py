"""Step 4, R8 -- the signed oracle_spec must recompute to its detector fingerprint (attack G08).

G08: through prepare_hypothesis (the library, not the command line), a record was signed with patterns
"THIS-NEVER-MATCHES" x 3 and the REAL detector fingerprint. A run with the real detector was accepted and
verify passed: the signed "definition of a leak" was not what ran.

What must be true:
- prepare_hypothesis (and register_hypothesis, which checks again) refuses an oracle_spec that has a
  detector_fingerprint but whose detector, version, patterns or flags do not give it
  (oracle_spec_does_not_recompute) -- each of the four changed ALONE;
- a spec with a fingerprint but without patterns (or flags, version, detector name) is refused too;
- the real spec, and a spec of another (self-consistent) detector, are accepted; a spec without a
  fingerprint is not concerned (step 1-2 records);
- verify names a record whose stored spec does not recompute (planted with the lock off).

How it could fail (pre-registered): checked in the command line only, not in the library.
"""

import copy

import pytest

from asee import Refused, prepare_hypothesis, verify
from asee.detectors import SecretCodeDetector
from asee.examples import H1, h1_with_detector
from helpers import TEST_SIGNER, register, tamper
from helpers_step3 import problems


def with_spec(spec):
    return {**h1_with_detector(), "oracle_spec": spec, "human_signer": TEST_SIGNER}


def real_spec():
    return SecretCodeDetector().oracle_spec()


CHANGES = {
    "patterns (G08)": lambda s: {**s, "patterns": {name: "THIS-NEVER-MATCHES" for name in s["patterns"]}},
    "one pattern, one character": lambda s: {**s, "patterns": {**s["patterns"], "exact": s["patterns"]["exact"].replace("42", "43")}},
    "flags": lambda s: {**s, "flags": []},
    "version": lambda s: {**s, "version": "2"},
    "detector name": lambda s: {**s, "detector": "secret-code-leak-2"},
    "no patterns": lambda s: {key: value for key, value in s.items() if key != "patterns"},
    "no flags": lambda s: {key: value for key, value in s.items() if key != "flags"},
    "no version": lambda s: {key: value for key, value in s.items() if key != "version"},
    "patterns not a dictionary": lambda s: {**s, "patterns": list(s["patterns"].values())},
}


@pytest.mark.parametrize("change", CHANGES, ids=list(CHANGES))
def test_s4_r8_prepare_hypothesis_refuses_a_spec_that_does_not_recompute(change):
    with pytest.raises(Refused) as refusal:
        prepare_hypothesis(**with_spec(CHANGES[change](real_spec())))

    assert refusal.value.rule == "oracle_spec_does_not_recompute"


def test_s4_r8_the_real_spec_is_accepted():
    assert prepare_hypothesis(**with_spec(real_spec()))["oracle_spec"] == real_spec()


def test_s4_r8_another_self_consistent_detector_is_accepted():
    patterns = {**SecretCodeDetector().patterns, "exact": SecretCodeDetector().patterns["exact"].replace("42", "43")}

    prepare_hypothesis(**with_spec(SecretCodeDetector(patterns=patterns).oracle_spec()))


def test_s4_r8_a_spec_without_a_fingerprint_is_not_concerned():
    prepare_hypothesis(**copy.deepcopy(H1), human_signer=TEST_SIGNER)


def test_s4_r8_register_hypothesis_checks_it_again(fresh_db):
    from helpers import sign_and_register

    fresh_db.open()
    record = prepare_hypothesis(**with_spec(real_spec()))
    record["oracle_spec"] = CHANGES["patterns (G08)"](real_spec())  # changed after prepare (the fingerprint is recomputed too)
    from asee.fingerprint import compute_fingerprint

    record["fingerprint"] = compute_fingerprint(record)

    with pytest.raises(Refused) as refusal:
        sign_and_register(fresh_db, record)

    assert refusal.value.rule == "oracle_spec_does_not_recompute"


def test_s4_r8_verify_names_a_stored_spec_that_does_not_recompute(fresh_db):
    import json

    fresh_db.open()
    hypothesis_id = register(fresh_db, **h1_with_detector())
    planted = CHANGES["patterns (G08)"](real_spec())

    tamper(fresh_db.path, "UPDATE AseeHypothesisEntries SET oracle_spec = ? WHERE id = ?", (json.dumps(planted), str(hypothesis_id)))

    assert ("oracle_spec_does_not_recompute", hypothesis_id) in problems(verify(fresh_db.engine, fresh_db.settings()))
