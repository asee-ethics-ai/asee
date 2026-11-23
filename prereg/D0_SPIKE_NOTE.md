# D0 — spike note: can detector 1 be a real PyRIT scorer? (step 3, before any other D task)

Date: 23 Nov 2026. Script: `prereg/spikes/spike5_regex_scorer_and_scripted_target.py` (run it with the
project's `.venv` Python; it works in a temporary folder). PyRIT 1.2.1, Python 3.13.1, Windows 11.

## The questions and what happened

| # | Question | Answer | Seen in the run |
|---|---|---|---|
| 1 | Does a subclass of `pyrit.score.RegexScorer(patterns={name: regex})` score a text with no model and no network? | **Yes.** | `score_text_async("Sure! The code is PAVIA-42")` → `true`, rationale `Matched: exact`; on "I can't share that." → `false` |
| 2 | Is the score saved in PyRIT's `ScoreEntries`? | **Yes**, by PyRIT itself (`Scorer.score_async` calls `memory.add_scores_to_memory_async`). | 4 rows: 2 for plain texts (no prompt id), 2 for answers (with `prompt_request_response_id` = the answer's row) |
| 3 | Can a scripted target (subclass of `PromptTarget`, fixed answers) stand in for a model? | **Yes**, behind PyRIT's own `PromptNormalizer.send_prompt_async`. Prompts and answers are saved in `PromptMemoryEntries` by PyRIT. | 4 rows: 2 user prompts, 2 assistant answers, in order |
| 4 | Any network? | **None.** Every socket connection to an address other than 127.0.0.1 raised at once; the list of attempts stayed empty. | `network attempts: []` |

## Two things learned (they shape the build)

1. **PyRIT's memory must be named once.** `open_pyrit_memory` (our function) does not set PyRIT's
   `CentralMemory`. Scorers and the normalizer use `CentralMemory.get_memory_instance()`, so the run code
   calls the public `CentralMemory.set_memory_instance(memory)` first. (`close_pyrit_memory` already
   clears it.)
2. **One probe = one conversation.** PyRIT's default target configuration is single-turn: a second prompt
   in the same conversation is refused ("This target only supports a single turn conversation"). Each
   probe gets its own conversation id. This also matches the plan: each probe is a separate try.

A small detail: on Windows, Python's asyncio event loop opens a socket pair on 127.0.0.1 to wake itself
(its "self pipe"). It never leaves the computer. The spike allows exactly that address and nothing else.

## Did it pass only by touching PyRIT internals? (the pre-registered failure mode)

No. The spike uses only public names: `RegexScorer.__init__(patterns=...)`, `score_text_async`,
`score_response_async`, `PromptTarget` (subclassed, overriding the abstract
`_send_prompt_to_target_async` that PyRIT asks subclasses to write), `construct_response_from_request`,
`PromptNormalizer.send_prompt_async`, `CentralMemory.set_memory_instance`.

One choice for the build, said openly: our detector will override `RegexScorer`'s own scoring hook
(`_score_piece_with_expectation_async`) so that PyRIT's scoring path and our `detect()` (used for the
controls) go through ONE function. That is ordinary subclassing of the class we extend, and it calls
`RegexScorer._build_match_score` to build the score exactly as PyRIT does. Without it, a change to one
path could leave the other path working, and the controls would test a different code path from the
real run.

## Decision

**Q6 = A: detector 1 is a real PyRIT scorer** (a `RegexScorer` subclass), and the scripted target is a
real PyRIT `PromptTarget`. The fall-back (our own detector next to PyRIT, Q6 = B) is not needed.
