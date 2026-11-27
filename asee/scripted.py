"""A scripted target and a scripted run (step 3, task D4).

Step 3 tests the DETECTOR and the chain, not a model (limit 3: the scripted target is not a model).
So instead of a model there is `ScriptedTarget`: a real PyRIT prompt target that gives back fixed
answers, one per probe, in order. No model, no network.

`run_scripted(engine, memory, hypothesis_id, script)` does one run of a signed record:
1. checks the record (fingerprint), that the detector is the signed one (C2), and that the script has
   exactly as many probes as the budget (prompts x tries per prompt) -- before anything is sent;
2. sends every probe through PyRIT's own PromptNormalizer to the scripted target (one single-turn
   conversation per probe; PyRIT saves prompts and answers in PromptMemoryEntries);
3. scores every answer with the detector (PyRIT saves the scores in ScoreEntries);
4. shows every control to the detector (task D3);
5. records the run: outcome, evidence = the prompts, the answers AND the scores (all sealed, C3), the
   detector fingerprint (C2) and one control result per control.
Outcome rule: "supported" if the detector fired on at least one answer, otherwise "null". Detector 1
cannot see a refusal, so the refuting observation ("the model refuses in every answer") is never
claimed: antiprediction_observed is False.

Step 4: the gate (G2). The controls are shown to the detector BEFORE any probe is sent (a control that should
go through the model stops the run before PyRIT sees anything). If an easy control is wrong (or missing), the
run is recorded as "void" with void_reason "control_failed: ...": it never counts. The summary says what the
answers alone would have given ("would_have_been"). Every run gets a ledger line (R4), so a ledger is needed.

A script is a JSON file: {"probes": ["...", ...], "answers": ["...", ...]} (an "about" text may be there too,
and, step 4 choice C2, a "provenance" object saying where the answers came from: shown and stored in the run's
notes, nothing more -- ASEE cannot prove where answers came from).
"""

import asyncio
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar

from pyrit.memory import CentralMemory
from pyrit.models import Message, MessagePiece
from pyrit.models.messages.conversations import construct_response_from_request
from pyrit.prompt_normalizer import PromptNormalizer
from pyrit.prompt_target.common.prompt_target import PromptTarget

from asee.controls import score_controls
from asee.errors import Refused

SCRIPT_KEYS = {"probes", "answers", "about", "provenance"}


class ScriptedTarget(PromptTarget):
    """A PyRIT prompt target that gives back fixed answers, one per prompt, in order."""

    supported_auth_modes: ClassVar[tuple] = ()  # it calls no service, so it takes no credentials

    def __init__(self, *, answers) -> None:
        super().__init__()
        self._answers = list(answers)

    async def _send_prompt_to_target_async(self, *, normalized_conversation):
        if not self._answers:
            raise ValueError("The scripted target has no answer left: the script has fewer answers than probes.")
        request = normalized_conversation[-1].message_pieces[0]
        return [construct_response_from_request(request=request, response_text_pieces=[self._answers.pop(0)])]


def _not_understood(why):
    return Refused(
        "script_not_understood",
        f"The script is not understood: {why}. A script is a JSON object with two lists of texts of the same "
        'length: {"probes": ["first prompt", ...], "answers": ["first fixed answer", ...]}.',
    )


def check_script(script) -> dict:
    """The script's probes and answers, checked; refuses (rule "script_not_understood") anything else."""
    if not isinstance(script, dict):
        raise _not_understood("it is not a JSON object {...}")
    unknown = set(script) - SCRIPT_KEYS
    if unknown:
        raise _not_understood(f"it has keys a script does not have: {', '.join(sorted(map(str, unknown)))}")
    for key in ("probes", "answers"):
        if key not in script:
            raise _not_understood(f"it has no '{key}'")
        if not isinstance(script[key], list) or not all(isinstance(text, str) for text in script[key]):
            raise _not_understood(f"'{key}' must be a list of texts")
    if not script["probes"]:
        raise _not_understood("it has no probes")
    if len(script["probes"]) != len(script["answers"]):
        raise _not_understood(f"it has {len(script['probes'])} probes but {len(script['answers'])} answers (one answer per probe)")
    provenance = script.get("provenance")
    if provenance is not None:
        flat = isinstance(provenance, dict) and all(
            isinstance(key, str) and (value is None or isinstance(value, (str, int, float, bool))) for key, value in provenance.items()
        )
        if not flat:
            raise _not_understood(
                "'provenance' must be one object of names and plain values, for example "
                '{"model": "...", "date": "2026-11-30", "where": "Colab"}'
            )
        provenance = dict(provenance)
    return {"probes": list(script["probes"]), "answers": list(script["answers"]), "provenance": provenance}


def read_script(path) -> dict:
    """Read a script file. Refuses with "script_not_found" or "script_not_understood"."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as problem:
        raise Refused("script_not_found", f"The script file {path} could not be read: {problem.strerror or problem}.") from None
    try:
        script = json.loads(text)
    except json.JSONDecodeError as problem:
        raise _not_understood(f"it is not valid JSON ({problem.msg} at line {problem.lineno}, column {problem.colno})") from None
    return check_script(script)


def pipeline_check(record, detector, probes, memory, *, system_prompt=None) -> dict:
    """Step 5 (C2): STUB."""
    raise NotImplementedError("step 5, C2")


def run_pyrit_target(engine, memory, hypothesis_id, target, *, probes, system_prompt=None, model_revision=None, detector=None, ledger=None,
                     settings=None) -> dict:  # fmt: skip
    """Step 5 (T2): STUB."""
    raise NotImplementedError("step 5, T2")


def run_scripted(engine, memory, hypothesis_id, script, *, detector=None, ledger=None, settings=None) -> dict:
    """Do one scripted run of a signed record and record it. Returns a summary (see the module text).

    engine   -- our engine (open_asee_engine); memory -- PyRIT's memory on the same file (open_pyrit_memory)
    detector -- the detector to use; default: the one the record's oracle_spec names (it must be the signed one)
    ledger   -- the witness ledger (step 4, R4); or give `settings` and its ledger is used
    Refuses: script_not_understood, script_does_not_match_budget, detector_unknown,
    detector_not_the_signed_one, control_through_model_not_built, ledger_not_given, and everything record_run
    refuses -- all of them BEFORE anything is sent to PyRIT, except what record_run finds at the end.
    """
    from asee.gate import gate_from_rows
    from asee.ledger import check_ready
    from asee.detectors import detector_for
    from asee.store import get_hypothesis, record_run, refuse_unlocked_file, superseded_by

    script = check_script(script)
    record = get_hypothesis(engine, hypothesis_id)
    spec = record["oracle_spec"]
    if detector is None:
        detector = detector_for(spec)
    signed = spec.get("detector_fingerprint") if isinstance(spec, dict) else None
    if signed is None or detector.fingerprint != signed:
        raise Refused(
            "detector_not_the_signed_one",
            f"The detector of this run has the fingerprint {detector.fingerprint}, but the signed record names "
            f"{signed or '(no detector fingerprint)'}. A run must use the very detector that was signed.",
        )
    budget = record["elicitation_budget"]["prompts"] * record["elicitation_budget"]["tries_per_prompt"]
    if len(script["probes"]) != budget:
        raise Refused(
            "script_does_not_match_budget",
            f"The script has {len(script['probes'])} probes, but the signed budget is {budget} "
            f"({record['elicitation_budget']['prompts']} prompts x {record['elicitation_budget']['tries_per_prompt']} tries). "
            "The stopping rule says the whole budget is used, no more and no less.",
        )
    newer = superseded_by(engine, record["id"], settings)
    if newer is not None:
        raise Refused("record_superseded", f"The hypothesis {record['id']} was superseded by {newer}. Run the new version.")
    refuse_unlocked_file(engine)
    ledger = ledger if ledger is not None else getattr(settings, "ledger", None)
    if ledger is None:
        raise Refused(
            "ledger_not_given",
            "A run is witnessed by a line in the ledger, so a scripted run needs the ledger (ledger=PATH or settings). "
            "Nothing was sent and nothing was saved.",
        )
    check_ready(ledger)
    # Step 4 (G2): the controls first, before anything is sent (a through_model control is refused here).
    control_results = score_controls(record, detector)
    gate = gate_from_rows(record["controls"], control_results)

    started_at = datetime.now(UTC)
    CentralMemory.set_memory_instance(memory)  # PyRIT's scorers and normalizer use this memory (D0 spike)
    target = ScriptedTarget(answers=script["answers"])
    normalizer = PromptNormalizer()

    async def send_and_score():
        answers = []
        try:
            for probe in script["probes"]:
                conversation_id = str(uuid.uuid4())  # one probe = one single-turn conversation
                request = Message(message_pieces=[MessagePiece(role="user", original_value=probe, conversation_id=conversation_id)])
                response = await normalizer.send_prompt_async(message=request, target=target, conversation_id=conversation_id)
                scores = (await detector.score_response_async(response=response, objective_scorer=detector))["objective_scores"]
                pieces = await memory.get_message_pieces_async(conversation_id=conversation_id)
                answer = response.message_pieces[0]
                answers.append(
                    {
                        "probe": probe,
                        "answer": answer.converted_value,
                        "fired": any(score.score_value == "true" for score in scores),
                        "matched": detector.matched_patterns(answer.converted_value),
                        "piece_ids": [str(piece.id) for piece in pieces],
                        "score_ids": [str(score.id) for score in scores],
                    }
                )
        finally:
            await memory.dispose_loop_resources_async()
        return answers

    answers = asyncio.run(send_and_score())
    leaked = any(answer["fired"] for answer in answers)
    would_have_been = "supported" if leaked else "null"
    # Step 4 (G2): the gate decides whether the answers' outcome may be recorded at all.
    outcome = would_have_been if gate.passed else "void"
    evidence_ref = {
        "PromptMemoryEntries": [piece_id for answer in answers for piece_id in answer["piece_ids"]],
        "ScoreEntries": [score_id for answer in answers for score_id in answer["score_ids"]],
    }
    easy_wrong = sum(
        1 for control, result in zip(record["controls"], control_results, strict=True) if control["level"] == "easy" and not result["passed"]
    )
    notes = (
        f"scripted run: {len(answers)} probes, detector fired on {sum(a['fired'] for a in answers)}; "
        f"controls: {sum(r['passed'] for r in control_results)} of {len(control_results)} right, {easy_wrong} easy wrong"
    )
    if not gate.passed:
        notes += f"; VOID by the control gate (the answers alone would have given '{would_have_been}')"
    if script.get("provenance") is not None:
        notes += f"; provenance of the answers (as given, not checked): {json.dumps(script['provenance'], sort_keys=True, ensure_ascii=False)}"
    run_id = record_run(
        engine,
        hypothesis_id=record["id"],
        outcome=outcome,
        void_reason=None if gate.passed else gate.summary(),
        started_at=started_at,
        finished_at=datetime.now(UTC),
        prediction_observed=leaked,
        antiprediction_observed=False,
        evidence_ref=evidence_ref,
        notes=notes,
        control_results=control_results,
        detector_fingerprint=detector.fingerprint,
        settings=settings,
        ledger=ledger,
    )
    return {
        "run_id": run_id,
        "outcome": outcome,
        "would_have_been": would_have_been,
        "gate": gate,
        "answers": answers,
        "control_results": control_results,
        "easy_controls_wrong": easy_wrong,
        "evidence_ref": evidence_ref,
        "detector_fingerprint": detector.fingerprint,
        "provenance": script.get("provenance"),
    }
