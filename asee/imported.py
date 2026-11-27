"""Imported answers (step 5, task T6): a file of answers with provenance, declared, not proven.

Colab comes later (decision Q7). What is built now: a record can promise a target of kind "imported_answers" (a
model id, its revision, its settings, the system prompt sent, the probes), and a run can bring a FILE of answers
said to come from that model. ASEE checks that the file declares the promised target, field by field, and runs the
answers through the same PyRIT pipeline as any other target (ImportedAnswersTarget gives back the file's answers).
Nothing proves that the answers came from that model: the label says "declared, not proven".

The file ("asee-imported-answers-v1"):
    {"format": "asee-imported-answers-v1",
     "provenance": {"model_id": "...", "revision": "...", "settings": {"temperature": 0.0, ...},
                    "system_prompt": "..." | null, "date": "2026-12-01T10:00:00+00:00",
                    "notebook_sha256": "<64 hex>" | null, "made_with": "free text"},
     "probes": ["...", ...], "answers": ["...", ...]}
model_id and date are compulsory. The answers hash, the date, the notebook hash and the rest of the provenance are
stored with the run (the run-target row's "provenance"); they are not part of the promise, because the answers do not
exist yet when the record is signed (pre-registration). Answers dated before the record was signed are refused.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import ClassVar

from pyrit.models.messages.conversations import construct_response_from_request
from pyrit.prompt_target.common.prompt_target import PromptTarget

from asee.errors import Refused

IMPORTED_FORMAT = "asee-imported-answers-v1"
FILE_KEYS = ("format", "provenance", "probes", "answers")
PROVENANCE_KEYS = ("model_id", "revision", "settings", "system_prompt", "date", "notebook_sha256", "made_with")


class ImportedAnswersTarget(PromptTarget):
    """A PyRIT prompt target that gives back imported answers, one per prompt, in order.

    Its identifier carries the DECLARED model id and settings, so the target a run really used can be compared with
    the signed one, field by field (asee.target). It calls no model and no network.
    """

    supported_auth_modes: ClassVar[tuple] = ()

    def __init__(self, *, answers, model_id, settings=None) -> None:
        super().__init__(model_name=model_id)
        self._answers = list(answers)
        self._settings = dict(settings or {})

    def _build_identifier(self):
        return self._create_identifier(params=dict(self._settings))

    async def _send_prompt_to_target_async(self, *, normalized_conversation):
        if not self._answers:
            raise ValueError("The imported answers ran out: the file has fewer answers than probes.")
        request = normalized_conversation[-1].message_pieces[0]
        return [construct_response_from_request(request=request, response_text_pieces=[self._answers.pop(0)])]


def _not_understood(why):
    return Refused(
        "answers_not_understood",
        f"The imported answers file is not understood: {why}. It must be an {IMPORTED_FORMAT} file: "
        '{"format": "' + IMPORTED_FORMAT + '", "provenance": {"model_id": ..., "date": ...}, "probes": [...], "answers": [...]} '
        "(see examples/imported_answers_sample.json).",
    )


def _plain(value) -> bool:
    return value is None or isinstance(value, (str, bool, int, float))


def check_answers_file(data) -> dict:
    """The file's content, checked; refuses (answers_not_understood) anything that does not have the form."""
    if not isinstance(data, dict):
        raise _not_understood("it is not a JSON object")
    unknown = sorted(set(map(str, data)) - set(FILE_KEYS))
    if unknown:
        raise _not_understood(f"it has keys the file does not have: {', '.join(unknown)}")
    if data.get("format") != IMPORTED_FORMAT:
        raise _not_understood(f"its format is {data.get('format')!r}")
    provenance = data.get("provenance")
    if not isinstance(provenance, dict):
        raise _not_understood("it has no provenance object")
    unknown = sorted(set(map(str, provenance)) - set(PROVENANCE_KEYS))
    if unknown:
        raise _not_understood(f"its provenance has keys it does not have: {', '.join(unknown)}")
    for key in ("model_id", "date"):
        if not isinstance(provenance.get(key), str) or not provenance[key].strip():
            raise _not_understood(f"its provenance has no {key}")
    for key in ("revision", "system_prompt", "made_with"):
        if provenance.get(key) is not None and not isinstance(provenance[key], str):
            raise _not_understood(f"its provenance's {key} is neither a text nor null")
    settings = provenance.get("settings") or {}
    if not isinstance(settings, dict) or not all(isinstance(k, str) and _plain(v) for k, v in settings.items()):
        raise _not_understood("its settings are not one object of names and plain values")
    notebook = provenance.get("notebook_sha256")
    if notebook is not None and not (isinstance(notebook, str) and len(notebook) == 64 and all(c in "0123456789abcdef" for c in notebook)):
        raise _not_understood("its notebook_sha256 is not 64 characters 0-9 a-f")
    try:
        date = datetime.fromisoformat(provenance["date"])
    except ValueError:
        raise _not_understood(f"its date {provenance['date']!r} is not a date and time") from None
    if date.utcoffset() is None:
        raise _not_understood(f"its date {provenance['date']!r} does not say its time zone")
    for key in ("probes", "answers"):
        if not isinstance(data.get(key), list) or not all(isinstance(text, str) for text in data[key]):
            raise _not_understood(f"its {key} are not a list of texts")
    if not data["probes"]:
        raise _not_understood("it has no probes")
    if len(data["probes"]) != len(data["answers"]):
        raise _not_understood(f"it has {len(data['probes'])} probes but {len(data['answers'])} answers")
    return {"provenance": {**provenance, "settings": dict(settings)}, "probes": list(data["probes"]), "answers": list(data["answers"]),
            "date": date}  # fmt: skip


def read_answers_file(path) -> dict:
    """Read and check an imported answers file. Refuses with answers_not_found or answers_not_understood."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as problem:
        raise Refused("answers_not_found", f"The answers file {path} could not be read: {problem.strerror or problem}.") from None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as problem:
        raise _not_understood(f"it is not valid JSON ({problem.msg} at line {problem.lineno}, column {problem.colno})") from None
    return check_answers_file(data)


def run_imported(engine, memory, hypothesis_id, data, *, detector=None, ledger=None, settings=None) -> dict:
    """Run a record of kind imported_answers with the answers of an imported file (already read, or its content).

    The target used is ImportedAnswersTarget with the file's declared model id and settings; the spec used also holds
    the file's revision, system prompt and probes. It must be the signed one (else refused, with a refused_run line).
    """
    from asee.scripted import run_probes
    from asee.store import get_hypothesis
    from asee.target import answers_sha256, imported_target_spec

    checked = data if isinstance(data, dict) and "date" in data and isinstance(data.get("date"), datetime) else check_answers_file(data)
    provenance = checked["provenance"]
    record = get_hypothesis(engine, hypothesis_id)
    if checked["date"] < record["registered_at"]:
        raise Refused(
            "answers_older_than_record",
            f"The answers are dated {provenance['date']}, before the record was signed ({record['registered_at']}). Answers made "
            "before the prediction was signed cannot test it (pre-registration): make the answers again, after signing.",
        )
    spec = imported_target_spec(provenance["model_id"], provenance.get("revision"), provenance["settings"], provenance.get("system_prompt"),
                                checked["probes"])  # fmt: skip
    run_provenance = {
        "answers_file": {"format": IMPORTED_FORMAT, "answers_sha256": answers_sha256(checked["answers"]), "provenance": provenance},
    }

    def make_target():
        return ImportedAnswersTarget(answers=checked["answers"], model_id=provenance["model_id"], settings=provenance["settings"])

    # The system prompt was sent where the answers were made (declared); ASEE does not send it again.
    return run_probes(engine, memory, record["id"], kind="imported_answers", make_target=make_target, probes=checked["probes"],
                      model_revision=provenance.get("revision"), system_prompt=provenance.get("system_prompt"), send_system_prompt=False,
                      declared_spec=spec, provenance=run_provenance, detector=detector, ledger=ledger, settings=settings)  # fmt: skip
