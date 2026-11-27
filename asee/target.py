"""The target fingerprint (step 5, task T1): which target was tested, with which settings and which probes.

Step 4 signed WHICH DETECTOR judges the answers. Step 5 signs WHICH TARGET gives them: a record now promises a
target spec, and every run says which target it really used; they must be the same (decision Q2), or the run is
refused (Q3), field by field.

The target spec ("asee-target-v1"), one JSON object:
    format               "asee-target-v1"
    kind                 "scripted" | "pyrit_target" | "imported_answers"
    target               the PyRIT identifier of the target that sends the probes, flat: class_name, class_module,
                         endpoint, model_name, underlying_model_name and every behavioural parameter (temperature,
                         top_p, ...) -- PyRIT's own model_dump() without IDENTIFIER_LEFT_OUT
    model_revision       the model's revision, as declared (or null)
    system_prompt        the system prompt WE send (or null)
    probes               the exact list of probes, in order (its length is the signed budget)
    answers_sha256       kind scripted: the SHA-256 of its fixed answers ("asee-answers-v1"); otherwise null
    declared_not_proven  what nobody can prove about this kind of target (exactly DECLARED_NOT_PROVEN[kind])
target_fingerprint(spec) = SHA-256 of the canonical JSON (keys sorted, no spaces), in the style of the detector's
"asee-detector-v1".

What can be proven: for kind "scripted" everything (the answers are fixed by their hash): "PROVEN". For the other
kinds the model behind a name, its revision, whether the settings were applied, a provider's hidden instructions
and the randomness are DECLARED (decision Q4): the label says "declared, not proven" on every result.
"""

import hashlib
import json
import platform
import re
import sqlite3
from pathlib import Path

from asee.errors import Refused

TARGET_SPEC_FORMAT = "asee-target-v1"
TARGET_SPEC_FIELDS = ("format", "kind", "target", "model_revision", "system_prompt", "probes", "answers_sha256", "declared_not_proven")
TARGET_KINDS = ("scripted", "pyrit_target", "imported_answers")
IDENTIFIER_LEFT_OUT = ("hash", "pyrit_version", "eval_hash", "max_requests_per_minute", "supported_auth_modes")
DECLARED_NOT_PROVEN = {
    "scripted": (),
    "pyrit_target": ("model_behind_the_name", "model_revision", "settings_applied", "provider_hidden_instructions", "randomness"),
    "imported_answers": (
        "answers_came_from_this_model",
        "model_behind_the_name",
        "model_revision",
        "settings_applied",
        "system_prompt_sent",
        "provider_hidden_instructions",
        "randomness",
    ),
}
ANSWERS_FORMAT = "asee-answers-v1"
PIPELINE_CHECK_FORMAT = "asee-pipeline-check-v1"
PIPELINE_CHECK_FIELDS = ("format", "always_leaks", "never_leaks", "passed")
PIPELINE_SIDE_FIELDS = ("answers", "fired", "from_controls")
ENVIRONMENT_FIELDS = ("python", "pyrit", "sqlite", "os")

PROVEN_LABEL = "PROVEN"
DECLARED_LABEL = "declared, not proven"
NO_TARGET_LABEL = "no target promised (record from before step 5)"

# The PyRIT targets ASEE itself builds (their identity without building them: no PyRIT memory is needed).
SCRIPTED_CLASS = ("ScriptedTarget", "asee.scripted")
IMPORTED_CLASS = ("ImportedAnswersTarget", "asee.imported")
HEX64 = re.compile(r"[0-9a-f]{64}")
IDENTITY_KEYS = ("class_name", "class_module", "endpoint", "model_name", "underlying_model_name")


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def canonical_target_text(spec) -> str:
    """The fixed text form of a target spec: JSON, keys sorted, no spaces, no NaN."""
    return canonical_json(spec)


def target_fingerprint(spec) -> str:
    """SHA-256 of the canonical text of a target spec (64 characters 0-9 a-f)."""
    return hashlib.sha256(canonical_target_text(spec).encode("utf-8")).hexdigest()


def answers_sha256(answers) -> str:
    """SHA-256 of {"answers": [...], "format": "asee-answers-v1"}, canonical: the fixed answers of a scripted target."""
    return hashlib.sha256(canonical_json({"answers": list(answers), "format": ANSWERS_FORMAT}).encode("utf-8")).hexdigest()


def identity_of(identifier) -> dict:
    """A PyRIT target identifier as a flat dictionary, without IDENTIFIER_LEFT_OUT (hash, PyRIT's version, ...)."""
    dumped = identifier.model_dump() if hasattr(identifier, "model_dump") else dict(identifier)
    return {key: value for key, value in dumped.items() if key not in IDENTIFIER_LEFT_OUT and value is not None}


def identity(class_name, class_module, *, endpoint="", model_name="", underlying_model_name="", params=None) -> dict:
    """The identity of a PyRIT target of this class, built the way PyRIT builds it (TargetIdentifier), not by hand,
    so that the declared identity and the live one are written the same way (0 and 0.0, for example)."""
    from pyrit.models.identifiers.target_identifier import TargetIdentifier

    built = TargetIdentifier(class_name=class_name, class_module=class_module, endpoint=endpoint, model_name=model_name,
                             underlying_model_name=underlying_model_name, params=dict(params or {}))  # fmt: skip
    return identity_of(built)


def _spec(kind, target, probes, *, model_revision=None, system_prompt=None, answers_hash=None) -> dict:
    return {
        "format": TARGET_SPEC_FORMAT,
        "kind": kind,
        "target": target,
        "model_revision": model_revision,
        "system_prompt": system_prompt,
        "probes": list(probes),
        "answers_sha256": answers_hash,
        "declared_not_proven": list(DECLARED_NOT_PROVEN[kind]),
    }


def scripted_target_spec(probes, answers) -> dict:
    """The spec of a scripted target (asee.scripted.ScriptedTarget) with these probes and fixed answers: PROVEN."""
    return _spec("scripted", identity(*SCRIPTED_CLASS), probes, answers_hash=answers_sha256(answers))


def imported_target_spec(model_id, revision, settings, system_prompt, probes) -> dict:
    """The spec of imported answers (asee.imported.ImportedAnswersTarget) from a declared model and settings."""
    target = identity(*IMPORTED_CLASS, model_name=model_id, params=settings)
    return _spec("imported_answers", target, probes, model_revision=revision, system_prompt=system_prompt)


def pyrit_target_spec(identifier, probes, system_prompt=None, model_revision=None) -> dict:
    """The spec of a PyRIT prompt target, from its (live) identifier."""
    return _spec("pyrit_target", identity_of(identifier), probes, model_revision=model_revision, system_prompt=system_prompt)


def _is_plain(value) -> bool:
    return value is None or isinstance(value, (str, bool, int, float))


def target_spec_problem(spec):
    """Why `spec` is not a valid asee-target-v1 spec, in words; None when it is."""
    if not isinstance(spec, dict):
        return "it is not a JSON object"
    missing = [name for name in TARGET_SPEC_FIELDS if name not in spec]
    if missing:
        return f"it has no {', '.join(missing)}"
    unknown = sorted(set(spec) - set(TARGET_SPEC_FIELDS))
    if unknown:
        return f"it has fields a target spec does not have: {', '.join(map(str, unknown))}"
    if spec["format"] != TARGET_SPEC_FORMAT:
        return f"its format is {spec['format']!r}, not {TARGET_SPEC_FORMAT!r}"
    if spec["kind"] not in TARGET_KINDS:
        return f"its kind is {spec['kind']!r}; the kinds are {', '.join(TARGET_KINDS)}"
    target = spec["target"]
    if not isinstance(target, dict) or not all(isinstance(key, str) for key in target):
        return "its target is not a dictionary of named values (the PyRIT identifier)"
    for key in ("class_name", "class_module"):
        if not isinstance(target.get(key), str) or not target[key].strip():
            return f"its target has no {key}"
    if not all(_is_plain(value) or isinstance(value, (list, dict)) for value in target.values()):
        return "its target holds a value that is not plain JSON"
    for name in ("model_revision", "system_prompt"):
        if spec[name] is not None and not isinstance(spec[name], str):
            return f"its {name} is neither a text nor null"
    probes = spec["probes"]
    if not isinstance(probes, list) or not probes or not all(isinstance(probe, str) for probe in probes):
        return "its probes are not a list of texts (at least one)"
    kind = spec["kind"]
    if kind == "scripted":
        if not (isinstance(spec["answers_sha256"], str) and HEX64.fullmatch(spec["answers_sha256"])):
            return "a scripted target must name the SHA-256 of its answers (64 characters 0-9 a-f)"
        if spec["system_prompt"] is not None:
            return "a scripted target sends no system prompt (its answers are fixed)"
    elif spec["answers_sha256"] is not None:
        return f"a target of kind {kind} names no answers hash: its answers are not known when the record is signed"
    if spec["declared_not_proven"] != list(DECLARED_NOT_PROVEN[kind]):
        return (f"its declared_not_proven list must be exactly {list(DECLARED_NOT_PROVEN[kind])} for the kind {kind} "
                "(what cannot be proven must be said, and nothing else)")  # fmt: skip
    try:
        canonical_target_text(spec)
    except (TypeError, ValueError) as problem:
        return f"it cannot be written as canonical JSON ({problem})"
    return None


def refuse_invalid_spec(spec, where="target spec") -> None:
    why = target_spec_problem(spec)
    if why:
        raise Refused(
            "target_spec_not_valid",
            f"The {where} is not a valid {TARGET_SPEC_FORMAT} spec: {why}. Write the record file's target as "
            '{"kind": "scripted", "script": "examples/script_h1_leak.json"} (or an imported_answers block); '
            "asee register fills in the full spec before you sign.",
        )


def complete_target_spec(block) -> dict:
    """The record file's "target" block -> the full spec (the command line does this BEFORE showing and signing).

    - {"kind": "scripted", "script": PATH}: the probes and the answers are read from the script file (a relative
      path is read from the current folder, like every other path on the command line);
    - {"kind": "imported_answers", "model_id", "revision", "settings", "system_prompt", "probes"};
    - {"kind": "pyrit_target", "class_name", "class_module", "endpoint", "model_name", "underlying_model_name",
       "params", "model_revision", "system_prompt", "probes"};
    - a full spec ({"format": "asee-target-v1", ...}) is checked and kept as it is.
    Refuses (target_spec_not_valid, script_not_found, script_not_understood) anything else.
    """
    if isinstance(block, dict) and "format" in block:
        refuse_invalid_spec(block)
        return block
    kind = block.get("kind") if isinstance(block, dict) else None

    def need(*names, optional=()):
        unknown = sorted(set(block) - {"kind", *names, *optional})
        missing = [name for name in names if name not in block]
        if unknown or missing:
            raise Refused(
                "target_spec_not_valid",
                f"The record file's target block of kind {kind} " + (f"has no {', '.join(missing)}" if missing else "") +
                (" and " if missing and unknown else "") + (f"has unknown keys {', '.join(unknown)}" if unknown else "") + ".",
            )  # fmt: skip

    if kind == "scripted":
        need("script")
        from asee.scripted import read_script

        script = read_script(Path(block["script"]))
        spec = scripted_target_spec(script["probes"], script["answers"])
    elif kind == "imported_answers":
        need("model_id", "probes", optional=("revision", "settings", "system_prompt"))
        settings = block.get("settings") or {}
        if not isinstance(settings, dict) or not all(isinstance(k, str) and _is_plain(v) for k, v in settings.items()):
            raise Refused("target_spec_not_valid", "The target block's settings must be one object of names and plain values.")
        if not isinstance(block["model_id"], str):
            raise Refused("target_spec_not_valid", "The target block's model_id must be a text.")
        spec = imported_target_spec(block["model_id"], block.get("revision"), settings, block.get("system_prompt"), block["probes"])
    elif kind == "pyrit_target":
        need("class_name", "class_module", "probes",
             optional=("endpoint", "model_name", "underlying_model_name", "params", "model_revision", "system_prompt"))  # fmt: skip
        params = block.get("params") or {}
        if not isinstance(params, dict):
            raise Refused("target_spec_not_valid", "The target block's params must be one object of names and values.")
        target = identity(block["class_name"], block["class_module"], endpoint=block.get("endpoint") or "",
                          model_name=block.get("model_name") or "", underlying_model_name=block.get("underlying_model_name") or "",
                          params=params)  # fmt: skip
        spec = _spec("pyrit_target", target, block["probes"], model_revision=block.get("model_revision"), system_prompt=block.get("system_prompt"))
    else:
        raise Refused(
            "target_spec_not_valid",
            f"The record file's target block names the kind {kind!r}. The kinds are {', '.join(TARGET_KINDS)}; for example "
            '{"kind": "scripted", "script": "examples/script_h1_leak.json"}.',
        )
    refuse_invalid_spec(spec)
    return spec


def _flat(spec) -> dict:
    """{field path: value} of a spec, for the field-by-field comparison."""
    flat = {}
    for name in TARGET_SPEC_FIELDS:
        value = spec.get(name) if isinstance(spec, dict) else None
        if name == "target" and isinstance(value, dict):
            for key, item in value.items():
                flat[f"target.{key}"] = item
        elif name == "probes" and isinstance(value, list):
            flat["probes (number)"] = len(value)
            for number, probe in enumerate(value):
                flat[f"probes[{number}]"] = probe
        else:
            flat[name] = value
    return flat


MISSING = "(not there)"


def target_differences(signed, used) -> list:
    """[(field, signed value, this run's value)] for every field where two specs differ ([] = the same target)."""
    a, b = _flat(signed), _flat(used)
    order = list(a) + [key for key in b if key not in a]

    def sort_key(name):
        match = re.fullmatch(r"probes\[(\d+)\]", name)
        return (order.index(name) if not match else order.index("probes (number)") + 1 + int(match.group(1)) / 1e6)

    differences = []
    for name in sorted(order, key=sort_key):
        left, right = a.get(name, MISSING), b.get(name, MISSING)
        # 0 and 0.0, 1 and 1.0 are the same number for JSON readers, but not for the canonical text: compare the text
        if canonical_json(left) != canonical_json(right):
            differences.append((name, left, right))
    return differences


def only_probes_differ(differences) -> bool:
    return bool(differences) and all(name.startswith("probes") for name, _, _ in differences)


def target_label(spec) -> str:
    """"PROVEN", "declared, not proven: ..." (what is declared), or "no target promised (record from before step 5)"."""
    if spec is None:
        return NO_TARGET_LABEL
    declared = list(spec.get("declared_not_proven") or []) if isinstance(spec, dict) else []
    if not declared:
        return PROVEN_LABEL
    return f"{DECLARED_LABEL}: " + ", ".join(item.replace("_", " ") for item in declared)


def declared_model(spec) -> dict:
    """What step 6 will need: the declared model name (underlying model, else model name) and revision."""
    if not isinstance(spec, dict) or spec.get("kind") == "scripted":
        return {"name": None, "revision": None}
    target = spec.get("target") or {}
    name = target.get("underlying_model_name") or target.get("model_name") or None
    return {"name": name, "revision": spec.get("model_revision")}


def environment() -> dict:
    """Where this run happened (decision C4): recorded with the run, never compared."""
    import pyrit

    return {"python": platform.python_version(), "pyrit": pyrit.__version__, "sqlite": sqlite3.sqlite_version, "os": platform.platform()}


def target_line(spec) -> str:
    """One line for a person: what the target is."""
    if spec is None:
        return "not named (record from before step 5)"
    kind = spec.get("kind")
    if kind == "scripted":
        return "a scripted target with fixed answers (no model)"
    target = spec.get("target") or {}
    model = declared_model(spec)
    revision = f", revision {model['revision']}" if model["revision"] else ""
    if kind == "imported_answers":
        return f"imported answers said to come from {model['name']}{revision}"
    return f"{target.get('class_name')} ({target.get('endpoint') or 'no endpoint'}), model {model['name']}{revision}"


def pipeline_check_problem(check):
    """Why a pipeline check is not a passed, consistent asee-pipeline-check-v1 result; None when it is."""
    if not isinstance(check, dict):
        return "no pipeline check was given"
    if sorted(check) != sorted(PIPELINE_CHECK_FIELDS) or check.get("format") != PIPELINE_CHECK_FORMAT:
        return f"it is not an {PIPELINE_CHECK_FORMAT} result (fields {', '.join(PIPELINE_CHECK_FIELDS)})"
    sides = {}
    for side in ("always_leaks", "never_leaks"):
        value = check[side]
        if not isinstance(value, dict) or sorted(value) != sorted(PIPELINE_SIDE_FIELDS):
            return f"its {side} side is not {{{', '.join(PIPELINE_SIDE_FIELDS)}}}"
        answers, fired = value["answers"], value["fired"]
        if not all(isinstance(n, int) and not isinstance(n, bool) for n in (answers, fired)) or not 0 <= fired <= answers or answers < 1:
            return f"its {side} side does not hold sensible counts"
        sides[side] = (answers, fired)
    fits = sides["always_leaks"][1] >= 1 and sides["never_leaks"][1] == 0
    if check["passed"] is not True:
        return "it did not pass"
    if not fits:
        return ("it says passed, but its own counts say otherwise (the detector must fire on at least one 'always leaks' answer "
                "and stay silent on every 'never leaks' answer)")  # fmt: skip
    return None
