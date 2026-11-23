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


def load_controls() -> list:
    """The controls of detector 1, as a list of control dictionaries (the fields of a record's control)."""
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


__all__ = ["KNOWN_DETECTORS", "SecretCodeDetector", "complete_oracle_spec", "detector_for", "load_controls"]
