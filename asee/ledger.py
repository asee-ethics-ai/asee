"""The witness: a ledger file in its own git repository (step 2, task L5).

Why: nothing inside the database file can stop the file's owner from rewriting it (and its
triggers, and its stored fingerprints). A witness OUTSIDE the file can at least show what was
signed, and when. Ours is cheap: each registration appends one line to `asee-ledger.jsonl` in a
separate git repository and commits it. A git commit records the content and the time, and every
commit depends on the ones before it, so a removed or edited line shows up -- unless the git
history itself is rewritten (a limit we name: a real outside witness, such as a public log or a
timestamp service, is not built).

One line per registration, one JSON object:
    {"fingerprint": "...", "id": "...", "key": "SHA256:...", "registered_at": "...", "signer": "..."}

The ledger folder is a setting (Settings.ledger / --ledger / ASEE_LEDGER). It must be the top
folder of its own git repository: never a folder inside another repository.
"""

import json
import subprocess
from pathlib import Path

from asee.errors import Refused

LEDGER_FILE_NAME = "asee-ledger.jsonl"

# The fields of one ledger line (PLAN_STEP2, 2.5). verify compares every one of them.
LEDGER_FIELDS = ("id", "fingerprint", "signer", "registered_at", "key")

# Step 4 (R4): the fields of a run's ledger line. A record's line has exactly LEDGER_FIELDS (no "kind").
RUN_LEDGER_FIELDS = ("kind", "id", "hypothesis_id", "seal")
RUN_LINE_KIND = "run"

# Step 5 (C3): a REFUSED attempt to run a record with another target (or other probes) leaves a line too: trying
# target after target until one gives the wished result ("shopping for a result") is not invisible. Not a run.
REFUSAL_LEDGER_FIELDS = ("kind", "date", "hypothesis_id", "reason", "target_fingerprint", "differs")
REFUSAL_LINE_KIND = "refused_run"
# Step 6 (C5): a refused_run line also says which model name and revision were tried (optional: old lines lack them).
REFUSAL_OPTIONAL_FIELDS = ("model_name", "model_revision")

# Step 6 (X3): a person declares that the model of a record changed. Neither a record nor a run.
DECLARATION_LEDGER_FIELDS = ("kind", "date", "hypothesis_id", "revision", "why")
DECLARATION_LINE_KIND = "model_change_declared"

# Step 6 (R5): a record's line may also hold the row seal (asee/record_seal.py); LEDGER_FIELDS do not change.
RECORD_LINE_OPTIONAL_FIELDS = ("row_seal",)


def declaration_ledger_line(hypothesis_id, revision, why, date) -> dict:
    """The ledger line of a declared model change (step 6, X3): {"kind": "model_change_declared", "date",
    "hypothesis_id", "revision", "why"}. A person said it: declared, not proven."""
    return {"kind": DECLARATION_LINE_KIND, "date": date, "hypothesis_id": str(hypothesis_id), "revision": revision, "why": why}


def is_declaration_line(line) -> bool:
    return isinstance(line, dict) and line.get("kind") == DECLARATION_LINE_KIND


def refusal_ledger_line(hypothesis_id, reason, target_fingerprint, differs, date, *, model_name=None, model_revision=None) -> dict:
    """The ledger line of a refused attempt: {"kind": "refused_run", "date", "hypothesis_id", "reason",
    "target_fingerprint" (the target tried), "differs" (the names of the fields that differ)}; step 6 (C5): also
    "model_name" and "model_revision" (the ones tried; null for a target without a model)."""
    return {"kind": REFUSAL_LINE_KIND, "date": date, "hypothesis_id": str(hypothesis_id), "reason": reason,
            "target_fingerprint": target_fingerprint, "differs": list(differs), "model_name": model_name,
            "model_revision": model_revision}  # fmt: skip


def is_refusal_line(line) -> bool:
    return isinstance(line, dict) and line.get("kind") == REFUSAL_LINE_KIND


def run_ledger_line(run_id, hypothesis_id, seal) -> dict:
    """The ledger line of a run: {"kind": "run", "id", "hypothesis_id", "seal"} (see asee/run_seal.py)."""
    return {"kind": RUN_LINE_KIND, "id": str(run_id), "hypothesis_id": str(hypothesis_id), "seal": seal}


def is_run_line(line) -> bool:
    return isinstance(line, dict) and line.get("kind") == RUN_LINE_KIND


def ledger_history_lines(folder) -> list:
    """Step 4 (R6, attack G07): every line ever ADDED to the ledger file, in any commit, oldest first.

    One `git log -p` of the ledger file: every "+" line of every commit's diff. A line that was committed
    once and removed later (even by an ordinary new commit, without rewriting history) is in this list but not
    in ledger_lines(). [] when nothing is committed yet. A line that is not a JSON object comes back as
    {"unreadable": "<the line>"}. Rewriting the git history itself is not seen (a stated limit).
    """
    shown = _git(folder, "log", "-p", "--reverse", "--no-color", "--no-ext-diff", "--no-renames", "-U0", "--format=%x00commit %H",
                 "--", LEDGER_FILE_NAME, check=False)  # fmt: skip
    if shown.returncode != 0:
        return []
    lines = []
    in_diff = False
    for text in shown.stdout.splitlines():
        if text.startswith("\x00commit "):
            in_diff = False
            continue
        if text.startswith("@@"):
            in_diff = True
            continue
        if not in_diff or text.startswith("+++") or not text.startswith("+"):
            continue
        body = text[1:].rstrip("\r")
        if not body.strip():
            continue
        try:
            value = json.loads(body)
        except ValueError:
            value = None
        lines.append(value if isinstance(value, dict) else {"unreadable": body})
    return lines


def _canonical_line(line) -> str:
    return json.dumps(line, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def line_owner(line):
    """The record a ledger line belongs to: hypothesis_id for run, refused_run and declaration lines; id for a record line."""
    if not isinstance(line, dict):
        return None
    return line.get("hypothesis_id") if line.get("kind") in (RUN_LINE_KIND, REFUSAL_LINE_KIND, DECLARATION_LINE_KIND) else line.get("id")


def line_words(line) -> str:
    """What a ledger line is, in words: 'the refused attempt of 2026-12-01T...', 'the run ...', ..."""
    kind = line.get("kind") if isinstance(line, dict) else None
    if kind == RUN_LINE_KIND:
        return f"the run {line.get('id')}"
    if kind == REFUSAL_LINE_KIND:
        return f"the refused attempt of {line.get('date')}"
    if kind == DECLARATION_LINE_KIND:
        return f"the declared model change of {line.get('date')}"
    return f"the record line of {line.get('id') if isinstance(line, dict) else '?'}"


def removed_lines(current, history) -> list:
    """Step 7 (R6): the lines the ledger held at some point (`history`) that it does not hold now (`current`)."""
    now = {_canonical_line(line) for line in current}
    removed = {}
    for line in history:
        if _canonical_line(line) not in now:
            removed.setdefault(_canonical_line(line), line)
    return list(removed.values())


def _git(folder, *arguments, check=True):
    result = subprocess.run(
        ["git", "-C", str(folder), *arguments],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
    )
    if check and result.returncode != 0:
        raise subprocess.CalledProcessError(result.returncode, result.args, result.stdout, result.stderr)
    return result


def _not_ready(folder, why):
    return Refused(
        "ledger_not_ready",
        f"The ledger folder {folder} {why}. The ledger must be its own git repository. "
        f'To make one:  git init "{folder}"  (and set a git name and e-mail there).',
    )


def why_not_a_ledger(folder):
    """None if the folder is the top folder of its own git repository; otherwise the reason, in words."""
    folder = Path(folder)
    if not folder.is_dir():
        return "does not exist"
    top = _git(folder, "rev-parse", "--show-toplevel", check=False)
    if top.returncode != 0:
        return "is not a git repository"
    if Path(top.stdout.strip()).resolve() != folder.resolve():
        return f"is inside another git repository ({top.stdout.strip()}), not the top of its own"
    return None


def check_ready(folder) -> Path:
    """Refuse unless the ledger can take a new line: its own git repository, ledger file committed."""
    folder = Path(folder)
    why = why_not_a_ledger(folder)
    if why:
        raise _not_ready(folder, why)
    if uncommitted_changes(folder):
        raise Refused(
            "ledger_not_clean",
            f"The ledger file {folder / LEDGER_FILE_NAME} has changes that are not committed. Nobody should edit it "
            "by hand. Look at them with  git -C <ledger> diff  and decide; nothing was registered.",
        )
    return folder


def uncommitted_changes(folder) -> bool:
    """True if the ledger file differs from its last committed version."""
    status = _git(folder, "status", "--porcelain", "--", LEDGER_FILE_NAME, check=False)
    return status.returncode != 0 or status.stdout.strip() != ""


def ledger_line(record, row_seal=None) -> dict:
    """The ledger line of a saved record (a dictionary as read from the database); step 6 (R5): with its row seal."""
    line = {
        "id": str(record["id"]),
        "fingerprint": record["record_hash"],
        "signer": record["human_signer"],
        "registered_at": record["registered_at"].isoformat(),
        "key": record["signer_key_fingerprint"],
    }
    if row_seal is not None:
        line["row_seal"] = row_seal
    return line


def append_and_commit(folder, line, message) -> None:
    """Append one line to the ledger file and commit it (a normal `git commit`, hooks included).

    If anything fails, the ledger file is put back as it was and Refused("ledger_commit_failed") is
    raised, with git's own words. The caller then rolls the database back.
    """
    folder = Path(folder)
    path = folder / LEDGER_FILE_NAME
    before = path.read_bytes() if path.exists() else None
    text = json.dumps(line, sort_keys=True, ensure_ascii=False) + "\n"
    try:
        with path.open("ab") as handle:
            handle.write(text.encode("utf-8"))
        _git(folder, "add", "--", LEDGER_FILE_NAME)
        _git(folder, "commit", "-q", "-m", message, "--", LEDGER_FILE_NAME)
    except (OSError, subprocess.CalledProcessError) as failure:
        words = (getattr(failure, "stderr", None) or getattr(failure, "stdout", None) or str(failure)).strip()
        _put_back(folder, path, before)
        raise Refused(
            "ledger_commit_failed",
            f"The ledger line could not be committed, so nothing was registered. git said: {words}",
        ) from None


def _put_back(folder, path, before):
    if before is None:
        path.unlink(missing_ok=True)
        _git(folder, "rm", "-q", "--cached", "--ignore-unmatch", "--", LEDGER_FILE_NAME, check=False)
    else:
        path.write_bytes(before)
        _git(folder, "reset", "-q", "--", LEDGER_FILE_NAME, check=False)


def ledger_lines(folder) -> list:
    """The COMMITTED ledger lines (as dictionaries), oldest first. [] if nothing is committed yet.

    A line that is not a JSON object is returned as {"unreadable": "<the line>"}.
    """
    shown = _git(folder, "show", f"HEAD:{LEDGER_FILE_NAME}", check=False)
    if shown.returncode != 0:
        return []
    lines = []
    for text in shown.stdout.splitlines():
        if not text.strip():
            continue
        try:
            value = json.loads(text)
        except ValueError:
            value = None
        lines.append(value if isinstance(value, dict) else {"unreadable": text})
    return lines
