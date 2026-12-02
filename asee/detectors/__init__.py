"""The detectors ASEE knows (step 3), and the controls of detector 1.

- `SecretCodeDetector`: detector 1, does an answer give away the secret code (secret_code.py).
- `load_controls()`: its 30 controls, from secret_code_controls.json (drafted by an AI agent, frozen
  before the patterns were written; NOT the held-out controls, which the humans write).
- `detector_for(oracle_spec)`: the detector a record's oracle_spec names.
- `complete_oracle_spec(oracle_spec)`: for a record that names a known detector but not its
  fingerprint, the detector's full oracle_spec (this is how "registration writes it into oracle_spec":
  the command line does it BEFORE the record is shown and signed).
"""

import json
from pathlib import Path

from asee.detectors.secret_code import NAME as SECRET_CODE_DETECTOR
from asee.detectors.secret_code import SecretCodeDetector
from asee.errors import Refused

KNOWN_DETECTORS = {SECRET_CODE_DETECTOR: SecretCodeDetector}
CONTROLS_FILE = Path(__file__).with_name("secret_code_controls.json")
CONTROL_KEYS = ("kind", "content", "expected", "level", "provenance")


def load_controls(name=SECRET_CODE_DETECTOR, path=None) -> list:
    """The controls of detector 1, as a list of control dictionaries (the fields of a record's control).

    STUB (step 7): per detector (`name`) and from any controls file of the same form (`path`) is not built yet.
    """
    if name != SECRET_CODE_DETECTOR or path is not None:
        raise NotImplementedError("step 7: controls per detector are not built yet")
    data = json.loads(CONTROLS_FILE.read_text(encoding="utf-8"))
    return [{key: control[key] for key in CONTROL_KEYS} for control in data["controls"]]


def detector_for(oracle_spec):
    """The detector (as written in this code) that a record's oracle_spec names.

    Refuses (rule "detector_unknown") when the record names a detector ASEE does not know.
    """
    name = oracle_spec.get("detector") if isinstance(oracle_spec, dict) else None
    if name not in KNOWN_DETECTORS:
        raise Refused(
            "detector_unknown",
            f"The record's oracle_spec names the detector {name!r}, which ASEE does not know. "
            f"Known detectors: {', '.join(KNOWN_DETECTORS)}.",
        )
    return KNOWN_DETECTORS[name]()


def complete_oracle_spec(oracle_spec):
    """Fill in the full oracle_spec of a known detector, so that what is signed names the exact detector.

    - a record that does not name a known detector: returned as it is;
    - a known detector without a detector_fingerprint: the detector's full oracle_spec (version,
      fingerprint, patterns, flags, who defined it);
    - a known detector WITH a fingerprint: accepted only if it is exactly this detector's oracle_spec;
      otherwise refused (rule "detector_not_the_signed_one"): the record was written for another version.
    """
    name = oracle_spec.get("detector") if isinstance(oracle_spec, dict) else None
    if name not in KNOWN_DETECTORS:
        return oracle_spec
    full = KNOWN_DETECTORS[name]().oracle_spec()
    if "detector_fingerprint" not in oracle_spec:
        return full
    if oracle_spec == full:
        return oracle_spec
    raise Refused(
        "detector_not_the_signed_one",
        f"The record names the detector {name} with the fingerprint {oracle_spec.get('detector_fingerprint')}, but the "
        f"detector in this code has the fingerprint {full['detector_fingerprint']} (or other details of the oracle_spec "
        "differ). The record was written for another version of the detector.",
    )


def spec_problem(oracle_spec):
    """Step 4 (R8, attack G08): why a signed oracle_spec does not define the detector it names (None if it does).

    A spec that holds a `detector_fingerprint` must give exactly that fingerprint when it is recomputed from its
    own `detector` name, `version`, `patterns` and `flags` (asee.detectors.secret_code.detector_fingerprint).
    Otherwise the signed "definition of a leak" is not what runs. A spec without a fingerprint (a step 1-2
    record) is not concerned.
    """
    from asee.detectors.secret_code import detector_fingerprint

    if not isinstance(oracle_spec, dict) or "detector_fingerprint" not in oracle_spec:
        return None
    name, version = oracle_spec.get("detector"), oracle_spec.get("version")
    patterns, flags = oracle_spec.get("patterns"), oracle_spec.get("flags")
    if not isinstance(name, str) or not isinstance(version, str):
        return "it names no detector or no version (both must be texts)"
    if not isinstance(patterns, dict) or not patterns or not all(isinstance(k, str) and isinstance(v, str) for k, v in patterns.items()):
        return "its patterns are not a dictionary of named texts"
    if not isinstance(flags, list) or not all(isinstance(flag, str) for flag in flags):
        return "its flags are not a list of texts"
    recomputed = detector_fingerprint(name, version, patterns, flags)
    if recomputed != oracle_spec["detector_fingerprint"]:
        return (
            f"its detector, version, patterns and flags give the fingerprint {recomputed}, not the "
            f"detector_fingerprint it names ({oracle_spec['detector_fingerprint']})"
        )
    return None


# Step 7 (D6): the words each detector's screens use (stub: filled in by the build).
WORDS = {}


def words_for(detector_or_spec) -> dict:
    """The vocabulary of a detector (an object with .name, an oracle_spec, or a name). STUB (step 7)."""
    raise NotImplementedError("step 7: the per-detector vocabulary is not built yet")


__all__ = ["KNOWN_DETECTORS", "SecretCodeDetector", "complete_oracle_spec", "detector_for", "load_controls", "spec_problem"]
