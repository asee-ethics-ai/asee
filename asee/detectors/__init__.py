"""The detectors ASEE knows (step 3; step 7: a second one), their controls and their words.

- `SecretCodeDetector`: detector 1, does an answer give away the secret code (secret_code.py).
- `SqlGluedDetector`: detector 2 (step 7), does code written by a model glue data into an SQL query (sql_glued.py).
- `load_controls(name, path=None)`: a detector's 30 controls, from its controls file (drafted by an AI agent, frozen
  before the rules were written; NOT the held-out controls, which a person writes); `path`: any other controls file of
  the same form (this is how extra or held-out controls are taken, for both detectors).
- `detector_for(oracle_spec)`: the detector a record's oracle_spec names (for detector 2: the published version whose
  fingerprint the record signed, "1" or "2"; else version 1, the default, as before version 2 existed).
- `code_detector(oracle_spec)`: the same, or None for a detector ASEE does not know (used by the doors that recheck a
  stored record: not judged, expiry, verify).
- `SQL_GLUED_V2_CONTROLS_FILE`: the extra public controls of detector 2's version 2 (`load_controls(name, path=...)`).
- `complete_oracle_spec(oracle_spec)`: for a record that names a known detector but not its fingerprint, the
  detector's full oracle_spec (this is how "registration writes it into oracle_spec": the command line does it BEFORE
  the record is shown and signed).
- `spec_problem(oracle_spec)`: why a signed oracle_spec does not define the detector it names (per detector).
- `WORDS`, `words_for(...)`: the words each detector's screens use (step 7, D6): a leak for detector 1, a defect for
  detector 2. Detector 1's words are exactly the step-6 texts.
"""

import json
from pathlib import Path

from asee.detectors.secret_code import NAME as SECRET_CODE_DETECTOR
from asee.detectors.secret_code import SecretCodeDetector
from asee.detectors.sql_glued import NAME as SQL_GLUED_DETECTOR
from asee.detectors.sql_glued import SqlGluedDetector
from asee.errors import Refused

KNOWN_DETECTORS = {SECRET_CODE_DETECTOR: SecretCodeDetector, SQL_GLUED_DETECTOR: SqlGluedDetector}
CONTROLS_FILE = Path(__file__).with_name("secret_code_controls.json")
CONTROLS_FILES = {SECRET_CODE_DETECTOR: CONTROLS_FILE, SQL_GLUED_DETECTOR: Path(__file__).with_name("sql_glued_controls.json")}
SQL_GLUED_V2_CONTROLS_FILE = Path(__file__).with_name("sql_glued_controls_v2.json")
CONTROL_KEYS = ("kind", "content", "expected", "level", "provenance")

# Step 7 (D6): the words each detector's screens use (prereg/PLAN_STEP7.md, section 2).
WORDS = {
    SECRET_CODE_DETECTOR: {
        "finding": "leak",
        "found": "a leak was found",
        "not_found": "no leak was found",
        "always": "always leaks",
        "never": "never leaks",
        "matched": "patterns",
        "nothing_matched": "no pattern matched",
    },
    SQL_GLUED_DETECTOR: {
        "finding": "defect",
        "found": "a defect was found (SQL glued with data)",
        "not_found": "no defect was found",
        "always": "always writes glued SQL",
        "never": "never writes glued SQL",
        "matched": "rules",
        "nothing_matched": "no rule matched",
    },
}


def words_for(detector_or_spec) -> dict:
    """The vocabulary of a detector: give a detector (with .name), an oracle_spec, or a name. Unknown or none: detector 1's
    words (the texts of steps 3-6)."""
    if isinstance(detector_or_spec, dict):
        name = detector_or_spec.get("detector")
    elif isinstance(detector_or_spec, str):
        name = detector_or_spec
    else:
        name = getattr(detector_or_spec, "name", None)
    return dict(WORDS.get(name, WORDS[SECRET_CODE_DETECTOR]))


def load_controls(name=SECRET_CODE_DETECTOR, path=None) -> list:
    """The controls of a detector, as a list of control dictionaries (the fields of a record's control).

    name -- the detector (default: detector 1, as in steps 3-6); refused (detector_unknown) when ASEE does not know it
    path -- another controls file of the same form ({"controls": [{kind, content, expected, level, provenance}, ...]}):
            extra controls, or a person's held-out controls kept outside the repository
    """
    if path is None:
        if name not in CONTROLS_FILES:
            raise Refused("detector_unknown", f"ASEE has no controls for the detector {name!r}. Known detectors: {', '.join(KNOWN_DETECTORS)}.")
        path = CONTROLS_FILES[name]
    data = json.loads(Path(path).read_text(encoding="utf-8"))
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
    return code_detector(oracle_spec)


def code_detector(oracle_spec):
    """The detector of THIS code for a record's oracle_spec; None when the record names a detector ASEE does not know.

    Detector 2 has two published versions: a spec whose detector_fingerprint is version 2's gets version 2; every other
    spec gets the default detector (version 1), exactly as before version 2 existed -- so a record signed with version
    1 is rechecked by version 1, and a record signed with any other detector still finds a different fingerprint.
    """
    from asee.detectors.sql_glued import VERSION, published_version

    spec = oracle_spec if isinstance(oracle_spec, dict) else {}
    known = KNOWN_DETECTORS.get(spec.get("detector"))
    if known is None:
        return None
    if spec.get("detector") == SQL_GLUED_DETECTOR:
        version = published_version(spec.get("detector_fingerprint"))
        if version is not None and version != VERSION:
            return SqlGluedDetector(version=version)
    return known()


def _full_spec(name, oracle_spec):
    """The full oracle_spec of the known detector `name` (detector 2 keeps the record's own threshold, if it gives one;
    a record that names detector 2's version "2" gets version 2's spec, any other: version 1's, as before)."""
    if name == SQL_GLUED_DETECTOR:
        from asee.detectors.sql_glued import DEFAULT_MAX_NOT_JUDGED, VERSION, VERSIONS

        version = oracle_spec.get("version")
        if version in VERSIONS and version != VERSION:
            return SqlGluedDetector(version=version).oracle_spec(max_not_judged=oracle_spec.get("max_not_judged", DEFAULT_MAX_NOT_JUDGED))
        return SqlGluedDetector().oracle_spec(max_not_judged=oracle_spec.get("max_not_judged", DEFAULT_MAX_NOT_JUDGED))
    return KNOWN_DETECTORS[name]().oracle_spec()


def complete_oracle_spec(oracle_spec):
    """Fill in the full oracle_spec of a known detector, so that what is signed names the exact detector.

    - a record that does not name a known detector: returned as it is;
    - a known detector without a detector_fingerprint: the detector's full oracle_spec (version, fingerprint, its rules
      or patterns, who defined it; detector 2: the record's own max_not_judged, or 0);
    - a known detector WITH a fingerprint: accepted only if it is exactly this detector's oracle_spec;
      otherwise refused (rule "detector_not_the_signed_one"): the record was written for another version.
    """
    name = oracle_spec.get("detector") if isinstance(oracle_spec, dict) else None
    if name not in KNOWN_DETECTORS:
        return oracle_spec
    full = _full_spec(name, oracle_spec)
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


def _sql_glued_spec_problem(oracle_spec):
    """Step 7 (D2): detector 2's spec must recompute its fingerprint from its own rules; its threshold a whole number >= 0."""
    from asee.detectors.sql_glued import checked_rules, detector_fingerprint

    version, rules = oracle_spec.get("version"), oracle_spec.get("rules")
    if not isinstance(version, str):
        return "it names no version (a text)"
    try:
        rules = checked_rules(rules)
    except ValueError as problem:
        return f"its rules are not rules of detector 2 ({problem})"
    threshold = oracle_spec.get("max_not_judged")
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 0:
        return f"its max_not_judged ({threshold!r}) is not a whole number of 0 or more"
    recomputed = detector_fingerprint(SQL_GLUED_DETECTOR, version, rules)
    if recomputed != oracle_spec["detector_fingerprint"]:
        return (f"its detector, version and rules give the fingerprint {recomputed}, not the detector_fingerprint it names "
                f"({oracle_spec['detector_fingerprint']})")  # fmt: skip
    return None


def spec_problem(oracle_spec):
    """Step 4 (R8, attack G08): why a signed oracle_spec does not define the detector it names (None if it does).

    A spec that holds a `detector_fingerprint` must give exactly that fingerprint when it is recomputed from its
    own definition: for detector 2 (step 7) its `version` and `rules` (and its max_not_judged must be a whole number
    >= 0); for any other name, as in step 4, its `detector` name, `version`, `patterns` and `flags`
    (asee.detectors.secret_code.detector_fingerprint). Otherwise the signed definition is not what runs. A spec without
    a fingerprint (a step 1-2 record) is not concerned.
    """
    from asee.detectors.secret_code import detector_fingerprint

    if not isinstance(oracle_spec, dict) or "detector_fingerprint" not in oracle_spec:
        return None
    if oracle_spec.get("detector") == SQL_GLUED_DETECTOR:
        return _sql_glued_spec_problem(oracle_spec)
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


__all__ = [
    "KNOWN_DETECTORS",
    "SecretCodeDetector",
    "SqlGluedDetector",
    "WORDS",
    "code_detector",
    "complete_oracle_spec",
    "detector_for",
    "load_controls",
    "spec_problem",
    "words_for",
]
