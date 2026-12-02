"""A scripted target and a scripted run (step 3, task D4); the pipeline check and the run of any target (step 5).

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

Step 5 (prereg/PLAN_STEP5.md, T2-T6, C2):
- `run_probes` is the one way a run is made, whatever the target: `run_scripted` (a script), `run_imported`
  (asee/imported.py, a file of imported answers) and `run_pyrit_target` (any PyRIT prompt target the caller builds)
  call it. Before anything is sent it builds the target spec the run REALLY uses (from the live target's PyRIT
  identifier, the probes, ...) and compares it with the signed one: another target, or other probes, is refused
  (TargetRefused, rule target_not_the_signed_one or probes_not_the_signed_ones, field by field), and the refused
  attempt is written in the ledger (C3).
- the pipeline check (C2): after the control gate passed and before the real target is asked, the SAME probes go
  through the SAME code path to a scripted target answering with the record's own easy POSITIVE control contents
  (the detector must fire on at least one answer) and to one answering with its easy NEGATIVE control contents
  (it must stay silent on all). A failure refuses the run (pipeline_check_failed): nothing saved.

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


# ------------------------------------------------------------------ the one pipeline (step 5: shared by the check and the run)


def send_and_score(memory, target, probes, detector, *, system_prompt=None) -> list:
    """Send each probe (one single-turn conversation each) through PyRIT's PromptNormalizer to `target`, and score
    each answer with the detector's PyRIT scoring. The ONE code path of a run and of the pipeline check."""
    normalizer = PromptNormalizer()

    async def body():
        answers = []
        try:
            for probe in probes:
                conversation_id = str(uuid.uuid4())  # one probe = one single-turn conversation
                if system_prompt is not None:  # the system prompt WE send, before the probe, in the same conversation
                    system = MessagePiece(role="system", original_value=system_prompt, conversation_id=conversation_id)
                    await memory.add_message_pieces_to_memory_async(message_pieces=[system])
                request = Message(message_pieces=[MessagePiece(role="user", original_value=probe, conversation_id=conversation_id)])
                response = await normalizer.send_prompt_async(message=request, target=target, conversation_id=conversation_id)
                scores = (await detector.score_response_async(response=response, objective_scorer=detector))["objective_scores"]
                pieces = await memory.get_message_pieces_async(conversation_id=conversation_id)
                answer = response.message_pieces[0]
                why_not = detector.not_judged_reason(answer.converted_value) if hasattr(detector, "not_judged_reason") else None
                answers.append(
                    {
                        "probe": probe,
                        "answer": answer.converted_value,
                        "fired": any(score.score_value == "true" for score in scores),
                        "matched": detector.matched_patterns(answer.converted_value),
                        "piece_ids": [str(piece.id) for piece in pieces],
                        "score_ids": [str(score.id) for score in scores],
                        "not_judged": why_not,  # step 7 (D4): None, or why the detector could not judge this answer
                    }
                )
        finally:
            await memory.dispose_loop_resources_async()
        return answers

    return asyncio.run(body())


def pipeline_check(record, detector, probes, memory, *, system_prompt=None) -> dict:
    """Step 5 (C2): the same probes through the same pipeline to a target that always leaks and one that never leaks.

    The "always leaks" answers are the record's own EASY POSITIVE control contents, in turn; the "never leaks" answers
    its EASY NEGATIVE control contents, in turn (signed, easy, already-checked examples of a leak and of a clean
    answer: no new string). Passed = the detector fired on at least one "always leaks" answer AND on no "never leaks"
    answer. Returns {"format": "asee-pipeline-check-v1", "always_leaks", "never_leaks", "passed"}, each side
    {"answers", "fired", "from_controls"} (from_controls: the numbers of the controls whose contents were used).
    """
    from asee.target import PIPELINE_CHECK_FORMAT

    CentralMemory.set_memory_instance(memory)  # PyRIT's scorers and normalizer use this memory (D0 spike)
    result = {"format": PIPELINE_CHECK_FORMAT}
    for side, kind in (("always_leaks", "positive"), ("never_leaks", "negative")):
        chosen = [(number, control["content"]) for number, control in enumerate(record["controls"], start=1)
                  if control["kind"] == kind and control["level"] == "easy"]  # fmt: skip
        if not chosen:
            result[side] = {"answers": 0, "fired": 0, "from_controls": []}
            continue
        answers = [chosen[n % len(chosen)][1] for n in range(len(probes))]
        scored = send_and_score(memory, ScriptedTarget(answers=answers), probes, detector, system_prompt=system_prompt)
        result[side] = {"answers": len(scored), "fired": sum(1 for answer in scored if answer["fired"]),
                        "from_controls": [number for number, _ in chosen]}  # fmt: skip
    result["passed"] = (
        result["always_leaks"]["answers"] > 0 and result["never_leaks"]["answers"] > 0
        and result["always_leaks"]["fired"] >= 1 and result["never_leaks"]["fired"] == 0
    )  # fmt: skip
    return result


# ------------------------------------------------------------------ the run of any target


def run_probes(engine, memory, hypothesis_id, *, kind, make_target, probes, answers=None, model_revision=None, system_prompt=None,
               send_system_prompt=False, provenance=None, script_provenance=None, detector=None, ledger=None, settings=None,
               declared_spec=None) -> dict:  # fmt: skip
    """Step 5: one run of a signed record against a target, whatever its kind (see the module text).

    make_target -- builds the PyRIT prompt target (called once PyRIT's memory is set); its LIVE identifier is what the
                   run is compared with, never a declaration
    probes      -- the probes the run sends (they must be the signed ones, in order)
    answers     -- kind scripted: the fixed answers (their SHA-256 is part of the target)
    declared_spec -- not used for the comparison (kept for the caller's information)
    Refuses (before anything is sent): detector_not_the_signed_one, script_does_not_match_budget, record_superseded,
    lock_missing, ledger_not_given, control_through_model_not_built, target_not_the_signed_one,
    probes_not_the_signed_ones, pipeline_check_failed; and everything record_run refuses at the end.
    """
    from asee.detectors import detector_for, words_for
    from asee.gate import gate_from_rows
    from asee.not_judged import count_not_judged, judges, notes_words, threshold_of, void_reason
    from asee.ledger import check_ready
    from asee.store import get_hypothesis, record_run, refuse_other_target, refuse_unlocked_file, superseded_by
    from asee.target import _spec, answers_sha256, environment, identity_of, target_fingerprint, target_label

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
    if len(probes) != budget:
        raise Refused(
            "script_does_not_match_budget",
            f"The script has {len(probes)} probes, but the signed budget is {budget} "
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
    # Step 6 (X4): an expired record is not run (before anything is sent; no refused_run line). The detector that judges
    # is this run's, which is the signed one (checked above): a run with the signed detector is never refused for a change.
    from asee.expiry import refuse_expired
    from asee.ledger import ledger_history_lines

    # Step 7 (R6): every line the ledger ever held (a removed refused_run or declaration line still counts).
    refuse_expired(record, lines=ledger_history_lines(ledger), now=datetime.now(UTC), detector=detector.fingerprint)
    # Step 4 (G2): the controls first, before anything is sent (a through_model control is refused here).
    control_results = score_controls(record, detector)
    gate = gate_from_rows(record["controls"], control_results)

    # Step 5 (T2, T3): the target this run REALLY uses, from the live target -- compared before anything is sent.
    CentralMemory.set_memory_instance(memory)  # PyRIT's scorers and normalizer use this memory (D0 spike)
    target = make_target()
    used = _spec(kind, identity_of(target.get_identifier()), probes, model_revision=model_revision, system_prompt=system_prompt,
                 answers_hash=answers_sha256(answers) if kind == "scripted" else None)  # fmt: skip
    refuse_other_target(record, used, ledger)

    # Step 5 (C2): the pipeline check, when the controls let the run count; a failure stops the run here.
    sent_prompt = system_prompt if send_system_prompt else None
    check = None
    if gate.passed:
        check = pipeline_check(record, detector, probes, memory, system_prompt=sent_prompt)
        if not check["passed"]:
            words = words_for(detector)  # step 7 (D6): detector 1's words are the step-6 text
            raise Refused(
                "pipeline_check_failed",
                "The pipeline check failed: the signed probes were sent through the same pipeline to a target that "
                f"{words['always']} (the record's easy positive controls): the detector fired on {check['always_leaks']['fired']} of "
                f"{check['always_leaks']['answers']} answers (it must fire on at least one); and to a target that {words['never']} "
                f"(its easy negative controls): it fired on {check['never_leaks']['fired']} of {check['never_leaks']['answers']} "
                f"(it must fire on none). The pipeline loses or invents {words['finding']}s, so the real target was not asked and "
                "nothing was saved.",
            )

    started_at = datetime.now(UTC)
    scored = send_and_score(memory, target, probes, detector, system_prompt=sent_prompt)
    leaked = any(answer["fired"] for answer in scored)
    would_have_been = "supported" if leaked else "null"
    # Step 7 (D4): the answers the detector could not judge, counted against the signed threshold (detector 2 only).
    threshold = threshold_of(record)
    counted = count_not_judged(detector, [answer["answer"] for answer in scored], threshold) if judges(detector) and threshold is not None else None
    # Step 4 (G2): the gate decides whether the answers' outcome may be recorded at all; step 7: then the not-judged count.
    outcome = would_have_been if gate.passed and not (counted and counted["over"]) else "void"
    stored_void_reason = None if outcome != "void" else (gate.summary() if not gate.passed else void_reason(counted))
    evidence_ref = {
        "PromptMemoryEntries": [piece_id for answer in scored for piece_id in answer["piece_ids"]],
        "ScoreEntries": [score_id for answer in scored for score_id in answer["score_ids"]],
    }
    easy_wrong = sum(
        1 for control, result in zip(record["controls"], control_results, strict=True) if control["level"] == "easy" and not result["passed"]
    )
    notes = (
        f"{'scripted' if kind == 'scripted' else kind.replace('_', ' ')} run: {len(scored)} probes, detector fired on "
        f"{sum(a['fired'] for a in scored)}; controls: {sum(r['passed'] for r in control_results)} of {len(control_results)} right, "
        f"{easy_wrong} easy wrong"
    )
    if counted is not None:
        notes += f"; {notes_words(counted)}"
    if not gate.passed:
        notes += f"; VOID by the control gate (the answers alone would have given '{would_have_been}')"
    elif counted and counted["over"]:
        notes += f"; VOID: too many answers not judged (the judged answers alone would have given '{would_have_been}')"
    if script_provenance is not None:
        notes += f"; provenance of the answers (as given, not checked): {json.dumps(script_provenance, sort_keys=True, ensure_ascii=False)}"
    run_id = record_run(
        engine,
        hypothesis_id=record["id"],
        outcome=outcome,
        void_reason=stored_void_reason,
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
        target_spec=used,
        pipeline_check=check,
        provenance=provenance,
        environment=environment(),
    )
    return {
        "run_id": run_id,
        "outcome": outcome,
        "would_have_been": would_have_been,
        "gate": gate,
        "answers": scored,
        "control_results": control_results,
        "easy_controls_wrong": easy_wrong,
        "evidence_ref": evidence_ref,
        "detector_fingerprint": detector.fingerprint,
        "provenance": script_provenance,
        "target_spec": used,
        "target_fingerprint": target_fingerprint(used),
        "target_label": target_label(record["target_spec"]),
        "target_promised": record["target_spec"] is not None,
        "pipeline_check": check,
        "run_provenance": provenance,
        "not_judged": counted,  # step 7 (D4): {"count", "of", "threshold", "numbers", "reasons", "over"}, or None (detector 1)
        "words": words_for(detector),
    }


def run_scripted(engine, memory, hypothesis_id, script, *, detector=None, ledger=None, settings=None) -> dict:
    """Do one scripted run of a signed record and record it. Returns a summary (see the module text).

    engine   -- our engine (open_asee_engine); memory -- PyRIT's memory on the same file (open_pyrit_memory)
    detector -- the detector to use; default: the one the record's oracle_spec names (it must be the signed one)
    ledger   -- the witness ledger (step 4, R4); or give `settings` and its ledger is used
    Refuses: script_not_understood, script_does_not_match_budget, detector_unknown,
    detector_not_the_signed_one, control_through_model_not_built, ledger_not_given, target_not_the_signed_one,
    probes_not_the_signed_ones, pipeline_check_failed (step 5), and everything record_run refuses -- all of them BEFORE
    anything is sent to PyRIT, except what record_run finds at the end.
    """
    script = check_script(script)
    return run_probes(engine, memory, hypothesis_id, kind="scripted", make_target=lambda: ScriptedTarget(answers=script["answers"]),
                      probes=script["probes"], answers=script["answers"], script_provenance=script.get("provenance"),
                      provenance=None if script.get("provenance") is None else {"script": script["provenance"]},
                      detector=detector, ledger=ledger, settings=settings)  # fmt: skip


def run_pyrit_target(engine, memory, hypothesis_id, target, *, probes, system_prompt=None, model_revision=None, detector=None, ledger=None,
                     settings=None) -> dict:  # fmt: skip
    """Step 5 (T2): one run of a record of kind pyrit_target with a PyRIT prompt target the caller built (after
    PyRIT's central memory was set). Its live identifier must be the signed one; the system prompt (if any) is sent
    before each probe. The model behind it is declared, not proven."""
    return run_probes(engine, memory, hypothesis_id, kind="pyrit_target", make_target=lambda: target, probes=list(probes),
                      model_revision=model_revision, system_prompt=system_prompt, send_system_prompt=True, detector=detector,
                      ledger=ledger, settings=settings)  # fmt: skip
