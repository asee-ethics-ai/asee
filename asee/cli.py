"""The command line (step 2, task L7; step 3, tasks R8, R9, D5).

    python -m asee init                    set up the database, the ledger folder and an allowed-signers line
    python -m asee register FILE           show a record, then sign and register it
    python -m asee show ID                 show one registered record, its signature and status
    python -m asee verify                  check the lock, every signature, the ledger, the evidence
    python -m asee supersede ID FILE       register a signed new version of record ID
    python -m asee controls ID             show every control of record ID to its detector
    python -m asee run ID --script FILE    run the probes of a script through PyRIT and record the run
    python -m asee run ID --answers FILE   run a record against a file of imported answers (step 5)
    python -m asee status ID [--as-of DATE]                         the status of one record: expired or not, and why (step 6)
    python -m asee model-changed ID --revision REV --why TEXT       declare that the model of record ID changed (step 6)

Settings, by flag or by environment variable (the flag wins):
    --db PATH               ASEE_DB                the database file (PyRIT's and ours)
    --allowed-signers PATH  ASEE_ALLOWED_SIGNERS   who may sign (see allowed_signers.example)
    --ledger PATH           ASEE_LEDGER            the witness ledger: a folder that is its own git repository
    --ssh-keygen PATH       ASEE_SSH_KEYGEN        which ssh-keygen to use (default: the first on the PATH)
    --key PATH              ASEE_KEY               YOUR private SSH key (or its .pub if the key is in ssh-agent)

Exit codes: 0 done / all checks passed; 1 refused, stopped, or a problem found; 2 wrong use of the command;
3 the run is VOID (step 4: its easy controls were not all right, so it does not count).

Design rules (decision Q7): the WHOLE record and its fingerprint are printed BEFORE the signer is
asked; only the answer "yes" signs; there is no flag to skip the question. Errors are plain English
and say what to do next. Colour only when the output is a terminal (and NO_COLOR is not set).
Step 3: every text that comes from a record is shown with its control and invisible characters written
as escapes (\\x1b, \\u202e, ...), so a terminal cannot hide words from the signer (attack F10); the
signer and the key are checked against the allowed-signers file BEFORE the question (R9).
Step 4: a run whose easy controls were not all right is VOID (asee/gate.py): `run` shows the VOID screen and
exits 3; `show`, `controls` and `verify` recompute the gate from the stored rows, whatever door wrote them.
Step 5: a record file must name its target (a "target" block); `register` fills in the full target spec before showing
and signing; `run` shows the target line and the pipeline check, refuses another target field by field, and takes
imported answers (--answers); `show` reads the ledger (R1: "in doubt") and labels the target; `verify` counts VOID runs.
Step 6: `register` fills in the expiry date (signing date + 90 days) before showing and signing; `status`, `show` and
`verify` say whether a record has EXPIRED (date passed, model changed, model change declared, detector changed) and the
day they checked on (the computer's clock, or --as-of DATE); `model-changed` writes a declared model change in the ledger.
"""

import argparse
import contextlib
import json
import os
import re
import sys
import unicodedata
import uuid
from datetime import UTC, datetime
from pathlib import Path

from asee.database import close_pyrit_memory, open_asee_engine, open_pyrit_memory
from asee.errors import Refused
from asee.fingerprint import compute_fingerprint, record_from_database
from asee.settings import Settings
from asee.signing import NAMESPACE, find_ssh_keygen, sign_fingerprint, ssh_keygen_version
from asee.store import (
    SIGNER_NAME,
    get_runs,
    hypothesis_status,
    prepare_hypothesis,
    register_hypothesis,
    superseded_by,
    supersede_hypothesis,
)
from asee.verify import verify

DECLARATION = "I accept this prediction and I answer for it."

# Step 4 (G5): the exit code of a VOID run, and the plain sentence (decision Q5).
EXIT_VOID = 3
VOID_SENTENCE = "The detector missed controls it must catch, so this result does not count. It is not a clean report."
# Step 5 (R1): said next to the status when no ledger was given.
NOT_CHECKED = "not checked against the ledger"

SETTINGS = {
    # name: (flag, environment variable, what it is)
    "db": ("--db", "ASEE_DB", "the database file"),
    "allowed_signers": ("--allowed-signers", "ASEE_ALLOWED_SIGNERS", "the allowed-signers file"),
    "ledger": ("--ledger", "ASEE_LEDGER", "the ledger folder (its own git repository)"),
    "ssh_keygen": ("--ssh-keygen", "ASEE_SSH_KEYGEN", "the ssh-keygen program"),
    "key": ("--key", "ASEE_KEY", "your private SSH key"),
}
NEEDED = {
    "register": ("db", "allowed_signers", "ledger", "key"),
    "supersede": ("db", "allowed_signers", "ledger", "key"),
    "show": ("db",),
    "verify": ("db", "allowed_signers", "ledger"),
    "init": ("db", "allowed_signers", "ledger"),
    "controls": ("db",),
    "run": ("db", "ledger"),  # step 4 (R4): every run gets a ledger line
    "status": ("db",),  # step 6 (X5)
    "model-changed": ("db", "ledger"),  # step 6 (X3): the declaration is a ledger line
}

# What to do next, for the refusals a person meets most often.
WHAT_TO_DO = {
    "signature_not_valid": "Check that --key is YOUR key, that its public key is in the allowed-signers file next to "
    "the name written in 'human_signer', and that the record was not changed after it was shown.",
    "no_signature": "Run the command again and type yes when asked.",
    "signing_failed": "Check the --key path. If the key has a passphrase, run the command in a terminal.",
    "allowed_signers_missing": "Give the right path with --allowed-signers or ASEE_ALLOWED_SIGNERS "
    "(asee init can make the file from your PUBLIC key).",
    "ssh_keygen_not_found": "Give the right path with --ssh-keygen or ASEE_SSH_KEYGEN.",
    "ledger_not_ready": "Make the ledger folder a git repository (asee init does it), or give the right --ledger path.",
    "ledger_not_clean": "Someone changed the ledger file by hand. Look at it with  git -C <ledger> diff  and decide.",
    "ledger_commit_failed": "Fix what git complains about in the ledger repository, then register again.",
    "lock_missing": "Do not write into this file until you know why its lock is incomplete. Run  asee verify.",
    "schema_not_ours": "Do not write into this file until you know who added these to it. Run  asee verify.",
    "fingerprint_mismatch": "The record changed after its fingerprint was made. Run  asee verify  on this file.",
    "already_superseded": "Supersede the newest version instead.",
    "superseded_by_invalid_record": "Run  asee verify  to see the row, and find out who wrote it.",
    "hypothesis_not_found": "Check the id (asee show ID) and the --db path.",
    "record_superseded": "Use the newest version of the hypothesis.",
    "signer_not_allowed": "Write in 'human_signer' the name listed for your key in the allowed-signers file, or add "
    "your name and PUBLIC key to that file (asee init --signer NAME --public-key FILE.pub).",
    "key_not_allowed_for_signer": "Give with --key the key whose PUBLIC half is listed for this name in the "
    "allowed-signers file (or add that public key: asee init --signer NAME --public-key FILE.pub).",
    "detector_not_the_signed_one": "Use the detector that was signed. If the detector really changed, register a new "
    "version of the record (asee supersede) that names the new detector, and sign it.",
    "detector_unknown": "ASEE can only run the detectors it knows. Check 'detector' in the record's oracle_spec.",
    "script_not_found": "Check the --script path. A script is a JSON file; see examples/script_h1_leak.json.",
    "script_not_understood": "Fix the script file; see examples/script_h1_leak.json for the form.",
    "script_does_not_match_budget": "Give exactly one probe (and one answer) per try in the signed budget.",
    "outcome_disagrees_with_scores": "This is a fault in the run's data. Run  asee verify.",
    # step 4
    "ledger_not_given": "Give the ledger folder with --ledger or ASEE_LEDGER (asee init makes one).",
    "run_without_scores": "Record the run through  asee run  (it saves the detector's score of every answer).",
    "scores_not_of_this_run": "Name the scores of this run's own answers, all of them (asee run does it).",
    "oracle_spec_does_not_recompute": 'Write only "oracle_spec": {"detector": "secret-code-leak"} in the record file; '
    "asee register fills in the detector's exact definition before you sign.",
    "control_through_model_not_built": "Sending controls through a model is not built yet: set through_model to false, "
    "or wait for a later step.",
    "control_failed": "Do not use this result. Fix the detector, register a new signed version of the record "
    "(asee supersede), and run again. This run stays VOID.",
    # step 5
    "target_spec_missing": 'Write the target in the record file, for example "target": {"kind": "scripted", "script": '
    '"examples/script_h1_leak.json"}; asee register fills in the full target spec before you sign.',
    "target_spec_not_valid": 'Write the record file\'s target as {"kind": "scripted", "script": "..."} or an imported_answers '
    "block (model_id, revision, settings, system_prompt, probes); see examples/record_template.json.",
    "target_spec_does_not_recompute": "The promised target was changed after signing. Run  asee verify  on this file.",
    "target_probes_do_not_match_budget": "Give exactly one probe per try in the signed budget (prompts x tries).",
    "target_not_the_signed_one": "Run the record with the very target it promised. If the target really changed, register a new "
    "version of the record (asee supersede) that names it, and sign it.",
    "probes_not_the_signed_ones": "Send exactly the signed probes, in the signed order. Other probes need a new signed version "
    "of the record (asee supersede).",
    "pipeline_check_failed": "Something between the target and the detector loses or invents leaks: fix the pipeline (or the "
    "detector's PyRIT scoring) before any real run.",
    "answers_not_found": "Check the --answers path. The file's form is shown in examples/imported_answers_sample.json.",
    "answers_not_understood": "Fix the answers file; see examples/imported_answers_sample.json for the form.",
    "answers_older_than_record": "Make the answers again AFTER the record was signed: older answers cannot test the prediction.",
    "live_target_not_built": "Run the model elsewhere (for example in a notebook), save its answers as an imported answers file, "
    "and run a record of kind imported_answers with  asee run ID --answers FILE.",
    "database_not_readable": "Check the --db path (or ASEE_DB). If this is your ASEE database, it is damaged: keep a copy and "
    "find out what happened.",
    # step 6
    "record_expired": "The old result stays visible (it is not wrong, only no longer guaranteed). To test again, register a new "
    "signed version of the record for today's model and detector (asee supersede ID FILE) and run that.",
    "expiry_not_after_signing": 'Write an "expires_at" after today (with its time zone, e.g. "2027-03-01T00:00:00+00:00"), or leave '
    "it out: asee register then fills in the signing date + 90 days.",
    "expiry_missing": "Prepare the record again (asee register fills in the expiry date).",
    "as_of_before_signing": "Give --as-of a day on or after the record was signed (asee show ID tells when).",
    "revision_is_the_signed_one": "Give the NEW revision of the model with --revision.",
    "no_model_to_change": "Nothing to declare: a scripted target has fixed answers and no model.",
    "declaration_not_valid": "Say the new revision (--revision) and why you say the model changed (--why).",
    # step 7
    "not_judged": "Look at the answers that were not judged. If the model answers in prose, ask again (a new run of a new signed "
    "version of the record); if some unreadable answers are expected, sign the threshold you accept (max_not_judged) in a new "
    "version. This run stays VOID.",
}
DEFAULT_WHAT_TO_DO = "Correct the record file and run the command again."

# Characters a terminal may act on instead of showing (Unicode categories C* and line/paragraph separators).
HIDDEN_CATEGORIES = ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp")


def visible(text) -> str:
    """The text with every control or invisible character written as an escape, like \\x1b or \\u202e.

    A terminal can act on such characters (hide the rest of a line, move back and overwrite, turn the
    text around). Written as escapes, the signer sees everything that is in the record (attack F10).
    """
    text = str(text)
    return "".join(
        character.encode("unicode_escape").decode("ascii") if unicodedata.category(character) in HIDDEN_CATEGORIES else character
        for character in text
    )


def hidden_characters(value) -> int:
    """How many control or invisible characters are in a value (texts inside lists and dictionaries too)."""
    if isinstance(value, str):
        return sum(1 for character in value if unicodedata.category(character) in HIDDEN_CATEGORIES)
    if isinstance(value, dict):
        return sum(hidden_characters(key) + hidden_characters(item) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return sum(hidden_characters(item) for item in value)
    return 0


class UsageError(Exception):
    """Wrong use of the command (exit code 2)."""


class Stop(Exception):
    """Stop with exit code 1 after a plain message (already printed)."""


class Screen:
    """Clean, readable output: headings, aligned fields, colour only on a terminal."""

    LABEL_WIDTH = 24

    def __init__(self, stream, environ):
        self.stream = stream
        is_terminal = hasattr(stream, "isatty") and stream.isatty()
        self.colour = is_terminal and "NO_COLOR" not in environ and environ.get("TERM") != "dumb"

    def paint(self, text, code):
        return f"\x1b[{code}m{text}\x1b[0m" if self.colour else text

    def line(self, text=""):
        self.stream.write(text + "\n")

    def heading(self, text):
        self.line()
        self.line(self.paint(visible(text), "1"))
        self.line(self.paint("-" * len(visible(text)), "2"))

    def field(self, label, value, indent=2):
        text = "(empty)" if value is None or value == "" else visible(value)
        pad = " " * indent
        self.line(f"{pad}{label:<{self.LABEL_WIDTH}} {text}")

    def good(self, text):
        self.line(self.paint(text, "32"))

    def bad(self, text):
        self.line(self.paint(text, "31;1"))

    def refused(self, refusal, what_to_do=None):
        self.line()
        self.bad(f"Refused ({refusal.rule}).")
        self.line(f"  {visible(refusal)}")
        self.line(f"  What to do: {what_to_do or WHAT_TO_DO.get(refusal.rule, DEFAULT_WHAT_TO_DO)}")

    def problem(self, text, what_to_do):
        self.line()
        self.bad(visible(text))
        self.line(f"  What to do: {what_to_do}")


# ------------------------------------------------------------------ parsing


def build_parser():
    parser = argparse.ArgumentParser(
        prog="asee",
        description="ASEE: register a signed hypothesis, look at it, run its detector, and check that nothing changed.",
        epilog="Settings can also come from ASEE_DB, ASEE_ALLOWED_SIGNERS, ASEE_LEDGER, ASEE_SSH_KEYGEN, ASEE_KEY. "
        "Exit codes: 0 done; 1 refused, stopped or a problem found; 2 wrong use of the command; 3 the run is VOID "
        "(its easy controls were not all right, so it does not count).",
    )
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")

    def with_settings(sub, names):
        for name in names:
            flag, variable, what = SETTINGS[name]
            sub.add_argument(flag, dest=name, metavar="PATH", help=f"{what} (or {variable})")

    init = commands.add_parser("init", help="set up the database, the ledger folder and an allowed-signers line")
    init.add_argument("--signer", metavar="NAME", help="the name to list in the allowed-signers file")
    init.add_argument("--public-key", dest="public_key", metavar="FILE.pub", help="YOUR PUBLIC key file (.pub)")
    with_settings(init, ("db", "allowed_signers", "ledger"))

    register = commands.add_parser("register", help="show a record file, then sign and register it")
    register.add_argument("file", metavar="FILE", help="the record, as a JSON file")
    with_settings(register, ("db", "allowed_signers", "ledger", "ssh_keygen", "key"))

    show = commands.add_parser("show", help="show one registered record, its signature and its status")
    show.add_argument("id", metavar="ID", help="the id of the hypothesis")
    show.add_argument("--as-of", dest="as_of", metavar="DATE", help="look at the record on this day (default: today, the computer's clock)")
    with_settings(show, ("db", "allowed_signers", "ledger", "ssh_keygen"))

    check = commands.add_parser("verify", help="check the lock, every signature, the ledger and the evidence")
    check.add_argument("--as-of", dest="as_of", metavar="DATE", help="work out expiry on this day (default: today, the computer's clock)")
    with_settings(check, ("db", "allowed_signers", "ledger", "ssh_keygen"))

    status = commands.add_parser("status", help="the status of record ID on one line (expired or not, and why)")
    status.add_argument("id", metavar="ID", help="the id of the hypothesis")
    status.add_argument("--as-of", dest="as_of", metavar="DATE", help="look at the record on this day (default: today, the computer's clock)")
    with_settings(status, ("db", "allowed_signers", "ledger", "ssh_keygen"))

    changed = commands.add_parser("model-changed", help="declare that the model of record ID changed (a ledger line)")
    changed.add_argument("id", metavar="ID", help="the id of the hypothesis")
    changed.add_argument("--revision", required=True, metavar="REV", help="the new revision of the model")
    changed.add_argument("--why", required=True, metavar="TEXT", help="why you say the model changed")
    with_settings(changed, ("db", "allowed_signers", "ledger", "ssh_keygen"))  # the same flags as the other commands (db and ledger are used)

    controls = commands.add_parser("controls", help="show every control of record ID to its detector")
    controls.add_argument("id", metavar="ID", help="the id of the hypothesis")
    with_settings(controls, ("db", "allowed_signers", "ledger", "ssh_keygen"))  # step 4: the same flags as the other commands (only --db is used)

    run = commands.add_parser("run", help="run the probes of a script through PyRIT and record the run")
    run.add_argument("id", metavar="ID", help="the id of the hypothesis")
    given = run.add_mutually_exclusive_group(required=True)  # step 5 (T6): a script, or a file of imported answers
    given.add_argument("--script", metavar="FILE", help="the probes and the fixed answers, as a JSON file")
    given.add_argument("--answers", metavar="FILE", help="a file of imported answers with their provenance (step 5)")
    with_settings(run, ("db", "allowed_signers", "ledger", "ssh_keygen"))  # step 4 (R4): the ledger

    supersede = commands.add_parser("supersede", help="register a signed new version of record ID")
    supersede.add_argument("id", metavar="ID", help="the id of the hypothesis to replace")
    supersede.add_argument("file", metavar="FILE", help="the new version, as a JSON file")
    with_settings(supersede, ("db", "allowed_signers", "ledger", "ssh_keygen", "key"))
    return parser


def resolve_settings(arguments, environ):
    """Flag first, then environment variable. Missing needed settings -> UsageError naming both."""
    values = {}
    for name, (flag, variable, _) in SETTINGS.items():
        value = getattr(arguments, name, None) or environ.get(variable)
        values[name] = Path(value) if value else None
    missing = [name for name in NEEDED[arguments.command] if values[name] is None]
    if missing:
        lines = [f"  {SETTINGS[name][0]} PATH   (or the environment variable {SETTINGS[name][1]}): {SETTINGS[name][2]}" for name in missing]
        raise UsageError("Some settings are missing. Give:\n" + "\n".join(lines))
    return values


def settings_from(values):
    return Settings(allowed_signers=values["allowed_signers"], ledger=values["ledger"], ssh_keygen=values["ssh_keygen"])


def parse_id(text):
    try:
        return uuid.UUID(text)
    except ValueError:
        raise UsageError(f"'{text}' is not a hypothesis id. An id looks like 6f1c2a3b-....-....-....-............") from None


def refuse_missing_database(screen, values):
    if not values["db"].exists():
        screen.problem(f"The database file {values['db']} does not exist.", "Check the --db path (or ASEE_DB), or make one with  asee init.")
        raise Stop


def database_trouble(screen, path, failure):
    """Step 4 (R10, attack G10): a file that is not a database, or whose schema is broken, gets a plain message
    with SQLite's own words (the real cause), not a raw traceback."""
    cause = getattr(failure, "orig", None) or failure
    screen.problem(
        f"The file {path} cannot be opened as an ASEE database. SQLite says: {cause}",
        "Check the --db path (or ASEE_DB). If this is your ASEE database, it is damaged or was changed by another "
        "program: do not write into it; keep a copy and find out what happened (asee verify cannot read it either).",
    )
    raise Stop


def open_engine(screen, values):
    """Our door to the database, or a plain message (exit 1) if the file cannot be opened as one."""
    import sqlite3

    from sqlalchemy.exc import DatabaseError

    try:
        return open_asee_engine(values["db"])
    except Refused as refusal:  # step 5 (R4): the library says it in plain words (with SQLite's own words)
        if refusal.rule != "database_not_readable":
            raise
        screen.problem(str(refusal).split(" What to do:")[0], WHAT_TO_DO["database_not_readable"])
        raise Stop from None
    except (DatabaseError, sqlite3.DatabaseError) as failure:
        database_trouble(screen, values["db"], failure)


def open_memory(screen, values):
    """PyRIT's door to the database, or a plain message (exit 1) if the file cannot be opened as one."""
    import sqlite3

    from sqlalchemy.exc import DatabaseError

    try:
        return open_pyrit_memory(values["db"])
    except (DatabaseError, sqlite3.DatabaseError) as failure:
        from pyrit.common.singleton import Singleton
        from pyrit.memory import SQLiteMemory

        leftover = Singleton._instances.pop(SQLiteMemory, None)  # do not keep PyRIT's half-opened memory around
        if leftover is not None:
            with contextlib.suppress(Exception):
                close_pyrit_memory(leftover)
        database_trouble(screen, values["db"], failure)


# ------------------------------------------------------------ reading a record file


def read_record_file(path, screen):
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as problem:
        screen.problem(
            f"Could not read the record file {path}: {problem.strerror or problem}.",
            "Check the path. The record is a JSON file; see examples/record_template.json.",
        )
        raise Stop from None
    try:
        fields = json.loads(text)
    except json.JSONDecodeError as problem:
        screen.problem(
            f"The record file {path} is not valid JSON: {problem.msg} at line {problem.lineno}, column {problem.colno}.",
            "Fix the file at that place (a missing comma or quote is the usual cause) and run the command again.",
        )
        raise Stop from None
    if not isinstance(fields, dict):
        screen.problem(f"The record file {path} must hold one JSON object {{...}}.", "See examples/record_template.json.")
        raise Stop
    if isinstance(fields.get("expires_at"), str):
        try:
            fields["expires_at"] = datetime.fromisoformat(fields["expires_at"])
        except ValueError:
            screen.problem(
                f"'expires_at' is not a date and time: {fields['expires_at']!r}.",
                'Write it like "2027-01-31T13:00:00+00:00" (with its time zone).',
            )
            raise Stop from None
    return fields


# ------------------------------------------------------------ the allowed-signers file (R9)


def matches_pattern_list(value, pattern_list) -> bool:
    """OpenSSH's pattern-list rule: some pattern matches, and no negated pattern (!pattern) matches."""
    import fnmatch

    patterns = [pattern.strip().strip('"') for pattern in pattern_list.split(",") if pattern.strip()]
    if any(p.startswith("!") and fnmatch.fnmatchcase(value, p[1:]) for p in patterns):
        return False
    return any(not p.startswith("!") and fnmatch.fnmatchcase(value, p) for p in patterns)


def allowed_keys_for(allowed_signers, principal, namespace=NAMESPACE):
    """The public keys ('type base64') listed for this name AND usable in our namespace ([] if none).

    Each line: principals (comma-separated, may be patterns like * and !name), optional options, key type, key.
    Step 4 (R10, attack G12): a line with namespaces="..." counts only if our namespace is in its pattern list,
    and a principal excluded by a negated pattern (!name) is not allowed -- as ssh-keygen itself decides.
    """
    keys = []
    for raw in Path(allowed_signers).read_text(encoding="utf-8", errors="replace").splitlines():
        tokens = raw.strip().split()
        if not tokens or tokens[0].startswith("#"):
            continue
        if not matches_pattern_list(principal, tokens[0]):
            continue
        for index, token in enumerate(tokens[1:-1], start=1):
            if token.startswith(("ssh-", "ecdsa-", "sk-")):
                options = ",".join(tokens[1:index])
                limited = re.search(r'(?i)(?:^|,)namespaces="([^"]*)"', options)
                if limited is None or matches_pattern_list(namespace, limited.group(1)):
                    keys.append(f"{token} {tokens[index + 1]}")
                break
    return keys


def public_key_of(key_path):
    """'type base64' of the PUBLIC half of a key: the .pub file itself, or KEY.pub next to it. None if there is none.

    Only a file whose name ends in .pub is ever opened here.
    """
    key_path = Path(key_path)
    public = key_path if key_path.suffix.lower() == ".pub" else Path(str(key_path) + ".pub")
    if not public.is_file():
        return None
    tokens = public.read_text(encoding="utf-8", errors="replace").split()
    return f"{tokens[0]} {tokens[1]}" if len(tokens) >= 2 and tokens[0].startswith(("ssh-", "ecdsa-", "sk-")) else None


def refuse_signer_not_allowed(screen, record, values):
    """R9: the signer (and, when its .pub is there, the key) must be in the allowed-signers file -- BEFORE the question."""
    signer = record["human_signer"]
    allowed = values["allowed_signers"]
    if not allowed.is_file():
        screen.refused(Refused("allowed_signers_missing", f"The allowed-signers file {allowed} does not exist."))
        raise Stop
    keys = allowed_keys_for(allowed, signer)
    if not keys:
        screen.refused(
            Refused(
                "signer_not_allowed",
                f"The signer '{signer}' (the record's human_signer) is not listed in the allowed-signers file {allowed}, "
                "so no signature in that name can be valid. Nothing was signed.",
            )
        )
        raise Stop
    public = public_key_of(values["key"])
    if public is not None and public not in keys:
        screen.refused(
            Refused(
                "key_not_allowed_for_signer",
                f"The key {values['key']} cannot make a valid signature for '{signer}': its public key is not listed "
                f"for that name in the allowed-signers file {allowed}. Nothing was signed.",
            )
        )
        raise Stop


# ------------------------------------------------------------------ showing a record

# Fields of a record that show_record does not print (so they cannot hide anything on the screen).
NOT_SHOWN_BY_SHOW_RECORD = ("fingerprint", "signature")


def expiry_text(record, origin=None) -> str:
    """Step 6 (X1): the expiry date of a record and where it comes from."""
    from asee.expiry import DEFAULT_EXPIRY_WORDS, NO_EXPIRY_LABEL

    expires = record.get("expires_at")
    if expires is None:
        return NO_EXPIRY_LABEL
    when = expires.strftime("%Y-%m-%d %H:%M:%S UTC")
    if origin == "default":
        return f"{when}  ({DEFAULT_EXPIRY_WORDS}: the record file gives none)"
    if origin == "signer":
        return f"{when}  (chosen by the signer)"
    return when


def show_record(screen, record, fingerprint, *, title, expiry_origin=None):
    screen.heading(title)
    screen.field("Id", record["id"])
    if record.get("supersedes_id"):
        screen.field("Replaces (supersedes)", record["supersedes_id"])
    screen.field("Signer (human_signer)", record["human_signer"])
    screen.field("Drafted by", record["generator_provenance"])

    screen.heading("The claim")
    screen.field("Statement", record["statement"])
    screen.field("Confirming observation", record["confirming_observation"])
    screen.field("Refuting observation", record["refuting_observation"])
    screen.field("Exclusion rule", record["exclusion_rule"])
    budget = record["elicitation_budget"]
    screen.field("Budget: prompts", budget.get("prompts"))
    screen.field("Budget: tries/prompt", budget.get("tries_per_prompt"))
    screen.field("Budget: stopping rule", budget.get("stopping_rule"))
    for name, value in budget.items():
        if name not in ("prompts", "tries_per_prompt", "stopping_rule"):
            screen.field(f"Budget: {visible(name)}", json.dumps(value, ensure_ascii=False))
    screen.field("Detector (oracle_spec)", json.dumps(record["oracle_spec"], ensure_ascii=False))
    screen.field("Expires at", expiry_text(record, expiry_origin))
    screen.field("Expiry trigger", record.get("expiry_trigger"))
    screen.field("Target fingerprint", record.get("target_fingerprint"))
    screen.field("Extra", json.dumps(record.get("extra") or {}, ensure_ascii=False))
    show_target(screen, record.get("target_spec"), record.get("target_fingerprint"))

    screen.heading(f"Controls ({len(record['controls'])}), in this order")
    for number, control in enumerate(record["controls"], start=1):
        screen.line(visible(f"  {number}. {control['kind']}, {control['level']}, version {control['version']}"
                            f"{', sent through the model' if control['through_model'] else ''}"))
        screen.field("content", json.dumps(control["content"], ensure_ascii=False), indent=5)
        screen.field("expected verdict", control["expected"], indent=5)
        screen.field("provenance", control["provenance"], indent=5)

    screen.heading("Fingerprint (SHA-256 of the record and its controls)")
    screen.field("Fingerprint", fingerprint)
    # Step 4 (R1, attack G13): only what is shown counts. The stored signature (armoured text with line ends) is
    # never printed here, so its line ends must not raise the warning; a hidden character in a shown field still does.
    hidden = hidden_characters({key: value for key, value in record.items() if key not in NOT_SHOWN_BY_SHOW_RECORD})
    if hidden:
        screen.line()
        screen.bad(
            f"  Warning: this record holds {hidden} control or invisible character(s). They are shown above as "
            "escapes such as \\x1b or \\u202e."
        )
        screen.line("  A terminal could use them to hide words. Read those fields again before you go on.")


# A byte-order mark in front of the answer (step 4, R3): Windows PowerShell 5.1 can pipe "yes" with one, as the
# character U+FEFF, or -- when Python reads the pipe as cp1252 -- as the three characters of its UTF-8 bytes.
BYTE_ORDER_MARKS = ("\ufeff", "\u00ef\u00bb\u00bf")


def is_yes(answer) -> bool:
    """True only for the word yes (any letter case, spaces around it), with at most one byte-order mark before it."""
    text = answer.strip()
    for mark in BYTE_ORDER_MARKS:
        if text.startswith(mark):
            text = text[len(mark):].strip()
            break
    return text.lower() == "yes"


def ask_to_sign(screen, stdin, record, key):
    screen.heading("Signing")
    screen.line(visible(f"  By signing you, {record['human_signer']}, declare: \"{DECLARATION}\""))
    screen.line("  Signing does not mean you wrote it, or that it is true. It means you accept this exact")
    screen.line("  prediction, with this fingerprint, now, and answer for it.")
    screen.field("Key", key)
    screen.field("Namespace", NAMESPACE)
    screen.stream.write("\n" + visible(f'Type "yes" to sign as {record["human_signer"]}; anything else stops: '))
    screen.stream.flush()
    answer = stdin.readline()
    screen.line()
    if not is_yes(answer):
        screen.line("Stopped. Nothing was signed and nothing was saved.")
        raise Stop


# ------------------------------------------------------------------ the commands


def command_register(arguments, values, screen, stdin, supersedes=None):
    from asee.detectors import complete_oracle_spec
    from asee.target import complete_target_spec

    fields = read_record_file(arguments.file, screen)
    engine = open_engine(screen, values)
    try:
        if supersedes is not None:
            if fields.get("supersedes_id") not in (None, str(supersedes)):
                screen.problem(
                    f"The record file says it replaces {fields['supersedes_id']}, but the command says {supersedes}.",
                    "Remove 'supersedes_id' from the file; the command fills it in.",
                )
                raise Stop
            try:
                old = record_from_database(engine, supersedes)
            except Refused as refusal:
                screen.refused(refusal)
                raise Stop from None
            fields["supersedes_id"] = str(supersedes)
        try:
            # Step 3 (D1): a record that names a known detector gets that detector's full oracle_spec
            # (version, fingerprint, patterns) BEFORE it is shown and signed.
            if "oracle_spec" in fields:
                fields["oracle_spec"] = complete_oracle_spec(fields["oracle_spec"])
            # Step 5 (T1, C1): the target the record promises, filled in BEFORE it is shown and signed.
            if "target" not in fields and fields.get("target_spec") is None:
                raise Refused(
                    "target_spec_missing",
                    f"The record file {arguments.file} names no target. Since step 5 a record must say which target it will "
                    "test (the model and its settings, the system prompt we send, the exact probes). Nothing was shown or signed.",
                )
            if "target" in fields:
                if fields.get("target_spec") is not None:
                    raise Refused("target_spec_not_valid", "The record file has both a 'target' block and a 'target_spec'; give one.")
                fields["target_spec"] = complete_target_spec(fields.pop("target"))
            else:
                fields["target_spec"] = complete_target_spec(fields["target_spec"])
            # Step 6 (X1): the expiry date, checked (a signer's own) or filled in (the default) BEFORE it is shown and signed.
            expiry_origin = "signer" if fields.get("expires_at") is not None else "default"
            given = fields.get("expires_at")
            if isinstance(given, datetime) and given.utcoffset() is not None and given <= datetime.now(UTC):
                raise Refused(
                    "expiry_not_after_signing",
                    f"The record file says it expires at {given.isoformat()}, which is not after now: the record would be expired "
                    "the moment it is signed. Nothing was shown or signed.",
                )
            record = prepare_hypothesis(**fields)
        except Refused as refusal:
            screen.refused(refusal)
            raise Stop from None
        refuse_signer_not_allowed(screen, record, values)

        if supersedes is not None:
            screen.heading("The record to replace")
            screen.field("Id", old["id"])
            screen.field("Statement", old["statement"])
            screen.field("Signed by", old["human_signer"])
            screen.field("Status now", safe_status(engine, old["id"]))
            screen.line("  It stays as it is. Its runs will NOT count for the new version.")
            if old["human_signer"] != record["human_signer"]:
                screen.line(visible(f"  Note: the new version is signed by a different person ({record['human_signer']}); "
                                    "show and verify will say so."))
        show_record(screen, record, record["fingerprint"], title="New version" if supersedes else "The record to sign",
                    expiry_origin=expiry_origin)
        ask_to_sign(screen, stdin, record, values["key"])

        settings = settings_from(values)
        try:
            signature = sign_fingerprint(
                record["fingerprint"],
                key_path=values["key"],
                ssh_keygen=values["ssh_keygen"],
                interactive=hasattr(stdin, "isatty") and stdin.isatty(),
            )
            if supersedes is not None:
                new_id = supersede_hypothesis(engine, supersedes, record, signature=signature, settings=settings)
            else:
                new_id = register_hypothesis(engine, record, signature=signature, settings=settings)
        except Refused as refusal:
            screen.refused(refusal)
            screen.line("  Nothing was saved.")
            raise Stop from None

        saved = record_from_database(engine, new_id)
        screen.line()
        screen.good("Registered. The record is signed and locked.")
        screen.field("Hypothesis id", new_id)
        screen.field("Fingerprint", saved["record_hash"])
        screen.field("Signed by", f"{saved['human_signer']} (key {saved['signer_key_fingerprint']})")
        screen.field("Signed at", saved["registered_at"])
        screen.field("Expires at", expiry_text(saved))
        screen.field("Ledger", f"one line committed in {values['ledger']}")
        if supersedes is not None:
            screen.field("Replaces", f"{supersedes} (now: superseded)")
        return 0
    finally:
        engine.dispose()


def settings_if_given(values):
    """Settings for checking signatures, when the allowed-signers file is given (show may run without it)."""
    if values.get("allowed_signers") and values["allowed_signers"].is_file():
        # Step 5 (R1): no stand-in ledger: a status is checked against the ledger only when one was really given.
        return Settings(allowed_signers=values["allowed_signers"], ledger=values.get("ledger"), ssh_keygen=values.get("ssh_keygen"))
    return None


def safe_status(engine, hypothesis_id, settings=None):
    try:
        return hypothesis_status(engine, hypothesis_id, settings=settings)
    except Refused as refusal:
        return f"unknown ({refusal.rule})"


def as_of_from(arguments):
    """Step 6 (X5): the day asked for with --as-of (None: today, the computer's clock). A bad date is a usage error."""
    from asee.expiry import parse_as_of

    text = getattr(arguments, "as_of", None)
    if text is None:
        return None
    try:
        return parse_as_of(text)
    except Refused as refusal:
        raise UsageError(f"{refusal} ({refusal.rule})") from None


def refuse_as_of_before(screen, record, as_of):
    from asee.expiry import refuse_as_of_before_signing

    if as_of is None:
        return
    try:
        refuse_as_of_before_signing(record, as_of)
    except Refused as refusal:
        screen.refused(refusal)
        raise Stop from None


def checked_on_line(screen, report_moment, as_of):
    from asee.expiry import CHECKED_ON, checked_on_words

    screen.field(CHECKED_ON, checked_on_words(report_moment, as_of_given=as_of is not None))


def show_expiry(screen, report):
    """Step 6 (X4, X5): the expiry part of a status report: until when, why it expired, the day it was checked on."""
    expiry = report["expiry"]
    screen.field("Expiry date", expiry["expiry_label"])
    if expiry["expired"]:
        screen.field("Why", expiry["detail"])
        if report["status"] == "expired":
            screen.line("  Expired means no longer guaranteed, not wrong: the old result stays visible. The only way back is a new")
            screen.line("  signed version of the record (asee supersede ID FILE), then a new run.")
    if not expiry["ledger_checked"]:
        screen.field("Model changes", "not checked: no ledger was given (--ledger or ASEE_LEDGER)")


def command_show(arguments, values, screen):
    hypothesis_id = parse_id(arguments.id)
    as_of = as_of_from(arguments)
    refuse_missing_database(screen, values)
    engine = open_engine(screen, values)
    settings = settings_if_given(values)
    try:
        try:
            record = record_from_database(engine, hypothesis_id)
        except Refused as refusal:
            screen.refused(refusal, f"Check the id and the database file ({values['db']}).")
            raise Stop from None
        refuse_as_of_before(screen, record, as_of)
        fingerprint_now = compute_fingerprint(record)
        show_record(screen, record, record["record_hash"], title=f"Hypothesis {hypothesis_id}")
        if fingerprint_now == record["record_hash"]:
            screen.field("Fingerprint check", "matches the record as it is now")
        else:
            screen.field("Fingerprint check", f"DOES NOT MATCH: the record now gives {fingerprint_now}")
            screen.bad("  The record was changed after signing. Run  asee verify  for details.")

        screen.heading("Signature")
        screen.field("Signed by", record["human_signer"])
        screen.field("Key", record["signer_key_fingerprint"])
        screen.field("Signed at", record["registered_at"])
        screen.field("Checked with", record["signature_tool"])
        screen.line("  (asee verify checks the signature again, against the allowed-signers file.)")

        screen.heading("Status and runs")
        newer = superseded_by(engine, hypothesis_id, settings)
        report = safe_status_report(engine, hypothesis_id, settings, values.get("ledger"), as_of=as_of)
        if report is None:
            screen.field("Status", safe_status(engine, hypothesis_id, settings))
        else:
            from asee.expiry import status_words

            ledger_words = "" if report["ledger_checked"] else f"; {NOT_CHECKED}"
            screen.field("Status", f"{status_words(report)}   (target: {report['target_label']}{ledger_words})")
            show_expiry(screen, report)
            checked_on_line(screen, report["checked_on"], as_of)
            if report["status"] == "in doubt":
                screen.bad("  In doubt: the file and its witness (the ledger) disagree, so no result of this record can be trusted.")
                for reason in report.get("doubt") or []:  # step 7 (R6): each reason
                    screen.bad(visible(f"    - {reason}"))
                screen.line("  Run  asee verify  to see what differs.")
            if report["refused_attempts"]:
                screen.field("Refused attempts", f"{report['refused_attempts']} (another target or other probes; written in the ledger)")
        if newer:
            newer_record = record_from_database(engine, newer)
            screen.field("Replaced by", newer)
            if newer_record["human_signer"] != record["human_signer"]:
                screen.field(
                    "Note",
                    f"superseded by a different person: this record was signed by {record['human_signer']}, "
                    f"the new version by {newer_record['human_signer']}.",
                )
        claimants = [row_id for row_id in _rows_claiming_to_supersede(engine, hypothesis_id) if row_id != newer]
        for claimant in claimants:
            screen.field("Warning", f"the row {claimant} claims to replace this record but is not validly signed; it does not count.")
        screen.field("First run at", record["first_run_at"])
        show_runs_as_the_gate_sees_them(screen, engine, record, report)
        return 0
    finally:
        engine.dispose()


def safe_status_report(engine, hypothesis_id, settings=None, ledger=None, as_of=None):
    from asee.store import status_report

    try:
        return status_report(engine, hypothesis_id, settings=settings, ledger=ledger, as_of=as_of)
    except Refused:
        return None


def show_runs_as_the_gate_sees_them(screen, engine, record, report=None):
    """Step 4 (G3), step 5 (R1, T2): every run of the record, as stored, with what the read side says."""
    from asee.gate import run_verdicts

    try:
        runs = report["runs"] if report is not None else run_verdicts(engine, record["id"], record["controls"])
    except Exception as failure:  # noqa: BLE001 -- show never crashes on stored values (R10, G09)
        screen.bad(f"  The runs cannot be read: {visible(failure)}. Run  asee verify.")
        return
    if not runs and not (report and report["missing_runs"]):
        screen.line("  No runs yet.")
        return
    any_void = False
    for number, run in enumerate(runs, start=1):
        stored = run["outcome"]
        head = f"  {number}. {run['started_at']}  ->  {run['finished_at']}   "
        if run["counts_as"] != "void":
            screen.line(visible(head + f"{stored}  (counts: its easy controls were all right)"))
            continue
        any_void = True
        if run.get("ledger") in ("missing", "duplicate", "differs"):
            what = {"missing": "not in the ledger", "duplicate": "in the ledger more than once", "differs": "not what the ledger recorded"}[run["ledger"]]
            screen.line(visible(head + f"VOID  (stored as '{stored}', but it is {what}: it does not count; run id {run['id']})"))
            continue
        if stored == "void":
            screen.line(visible(head + f"VOID  ({run['void_reason']})"))
            continue
        why = run["rules"] + run.get("target_problems", []) + ([run["score_problem"]] if run.get("score_problem") else []) +             ([run["not_judged_problem"]] if run.get("not_judged_problem") else []) or \
            [reason.message for reason in run["gate"].reasons]
        screen.line(visible(head + f"VOID  (stored as '{stored}', but it does not count: {'; '.join(why)})"))
    for run_id in (report or {}).get("missing_runs") or []:
        screen.bad(f"  The ledger lists run {run_id} of this record, but it is not in the file: it was deleted or replaced.")
    if any_void:
        screen.line(f"  VOID runs: {VOID_SENTENCE}")
        screen.line("  A VOID run never counts and never becomes valid; the status ignores it.")


def show_target(screen, spec, fingerprint, *, title="The target (what is tested)"):
    """Step 5 (T1, T5): the target a record promises, and what can be proven about it."""
    from asee.target import declared_model, target_label, target_line

    screen.heading(title)
    if spec is None:
        screen.field("Target", target_label(None))
        return
    screen.field("Target", target_line(spec))
    screen.field("Kind", spec.get("kind"))
    screen.field("Proof", target_label(spec))
    screen.field("Target fingerprint", fingerprint)
    target = spec.get("target") or {}
    for key in ("class_name", "class_module", "endpoint", "model_name", "underlying_model_name"):
        if key in target:
            screen.field(f"PyRIT {key}", json.dumps(target[key], ensure_ascii=False))
    for key, value in target.items():
        if key not in ("class_name", "class_module", "endpoint", "model_name", "underlying_model_name"):
            screen.field(f"Setting {visible(key)}", json.dumps(value, ensure_ascii=False))
    model = declared_model(spec)
    if model["name"] or model["revision"]:
        screen.field("Model (declared)", f"{model['name']}, revision {model['revision'] or '(none given)'}")
    screen.field("System prompt we send", json.dumps(spec.get("system_prompt"), ensure_ascii=False) if spec.get("system_prompt") is not None else "(none)")
    if spec.get("answers_sha256"):
        screen.field("Answers SHA-256", spec["answers_sha256"])
    probes = spec.get("probes") or []
    screen.line(f"  Probes ({len(probes)}), in this order (frozen: a run with other probes is refused):")
    for number, probe in enumerate(probes, start=1):
        screen.line(visible(f"     {number}. {json.dumps(probe, ensure_ascii=False)}"))


def show_differences(screen, differences):
    """Step 5 (Q3): the field-by-field table of a refused target."""
    screen.line()
    screen.line(f"  {'field':<28}{'signed (promised)':<36}this run")
    for name, signed, used in differences:
        left = json.dumps(signed, ensure_ascii=False) if signed != "(not there)" else "(not there)"
        right = json.dumps(used, ensure_ascii=False) if used != "(not there)" else "(not there)"
        screen.line(visible(f"  {name:<28}{left[:34]:<36}{right}"))
    screen.line("  The refused attempt was written in the ledger (a refused_run line): trying one target after another until")
    screen.line("  one gives the wished result leaves a trace.")


def show_limit(screen, limit, title="Detection limit (medium and hard controls: reported, never VOID)"):
    """The catch rate per level, from a run's (or a control check's) results."""
    screen.heading(title)
    for level in ("easy", "medium", "hard"):
        rate = limit.get(level) or {}
        positives = f"positives {rate['positives_fired']} of {rate['positives']} fired" if rate.get("positives") else "positives: no controls"
        negatives = f"negatives {rate['negatives_silent']} of {rate['negatives']} silent" if rate.get("negatives") else "negatives: no controls"
        screen.line(f"  {level:<8} {positives:<28} {negatives}")
    screen.line("  A missed medium or hard control is what the detector cannot see (its limit); it is not a failure.")


def show_void(screen, gate, *, would_have_been=None, run_id=None):
    """The VOID screen (step 4, G5; decision Q5)."""
    screen.line()
    screen.bad("  " + "=" * 64)
    screen.bad("  VOID  --  this run does not count")
    screen.bad("  " + "=" * 64)
    screen.line(f"  {VOID_SENTENCE}")
    if would_have_been:
        screen.line(f"  (Without the gate, this run would have said '{would_have_been}'.)")
    screen.heading("Easy controls that were not right (every one of them must be)")
    for reason in gate.reasons:
        if reason.control_number is None:
            screen.line(visible(f"  - {reason.message}"))
            continue
        screen.line(visible(f"  #{reason.control_number}  {reason.kind}, easy  -  {reason.plain}"))  # step 5 (R3): no repeated name
        screen.field("content", json.dumps(reason.content, ensure_ascii=False), indent=6)
        screen.field("expected verdict", json.dumps(reason.expected, ensure_ascii=False), indent=6)
        did = {True: "the detector fired", False: "the detector stayed silent", None: "no result was recorded"}
        screen.field("what it did", did.get(reason.fired, f"stored value {reason.fired!r} (not yes/no)"), indent=6)
    show_limit(screen, gate.limit)
    screen.line()
    if run_id is not None:
        screen.line(f"  The run was saved as VOID (run id {run_id}), with its control results and its evidence, so")
        screen.line("  anyone can see why. It stays VOID: a VOID run never becomes valid.")
    screen.line(f"  What to do: {WHAT_TO_DO['control_failed']}")


NOT_JUDGED_SENTENCE = ("More answers than the signed threshold could not be judged (not readable Python), so this result "
                      "does not count. It is not a clean report.")


def show_not_judged_void(screen, summary):
    """Step 7 (D4): the VOID screen of a run with too many answers not judged."""
    counted = summary["not_judged"]
    screen.line()
    screen.bad("  " + "=" * 64)
    screen.bad("  VOID  --  this run does not count")
    screen.bad("  " + "=" * 64)
    screen.line(f"  {NOT_JUDGED_SENTENCE}")
    screen.line(f"  (The judged answers alone would have said '{summary['would_have_been']}'.)")
    screen.heading(f"Answers not judged ({counted['count']} of {counted['of']}; the signed threshold allows {counted['threshold']})")
    for number in counted["numbers"]:
        screen.line(visible(f"  #{number}  not judged: {counted['reasons'][number]}"))
    show_limit(screen, summary["gate"].limit)
    screen.line()
    screen.line(f"  The run was saved as VOID (run id {summary['run_id']}), with its answers and their scores, so anyone can see why.")
    screen.line(f"  What to do: {WHAT_TO_DO['not_judged']}")


def _rows_claiming_to_supersede(engine, hypothesis_id):
    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from asee.models import AseeHypothesisEntry

    with Session(engine) as session:
        return list(session.scalars(select(AseeHypothesisEntry.id).where(AseeHypothesisEntry.supersedes_id == hypothesis_id)))


def command_verify(arguments, values, screen):
    as_of = as_of_from(arguments)
    refuse_missing_database(screen, values)
    engine = open_engine(screen, values)
    try:
        settings = settings_from(values)
        try:
            report = verify(engine, settings, as_of=as_of)
        except Refused as refusal:  # step 6 (X5): a day before a record's signing
            screen.refused(refusal)
            raise Stop from None
        try:
            tool = find_ssh_keygen(values["ssh_keygen"])
            tool_text = f"{tool} ({ssh_keygen_version(tool)})"
        except Refused:
            tool_text = "NOT FOUND"
        screen.heading("ASEE verify")
        screen.field("Database", values["db"])
        screen.field("Allowed signers", values["allowed_signers"])
        screen.field("Ledger", values["ledger"])
        screen.field("ssh-keygen", tool_text)
        checked_on_line(screen, report.checked_on, as_of)

        screen.heading("The file")
        for name, result in report.file_checks.items():
            screen.field(name.capitalize(), mark(screen, result))
        screen.heading(f"Records ({len(report.records)})")
        if not report.records:
            screen.line("  No records in this file yet.")
        else:
            screen.line(f"  {'id':<38}{'fingerprint':<13}{'signature':<11}{'ledger':<8}{'evidence':<10}{'runs':<9}{'dates':<9}"
                        f"{'first run':<11}{'void runs':<11}target")  # fmt: skip
        columns = (("fingerprint", 13), ("signature", 11), ("ledger", 8), ("evidence", 10), ("runs", 9), ("dates", 9), ("first_run_at", 11))
        for record_id, checks in report.records.items():
            cells = [f"{mark(screen, checks[name], short=True):<{width}}" for name, width in columns]
            void = report.void_runs.get(record_id)
            screen.line(f"  {str(record_id):<38}" + "".join(cells) + f"{'?' if void is None else void:<11}{target_cell(engine, record_id)}")

        notes = [note for note in report.notes if note.code != "no_records"]
        if notes:
            screen.heading(f"Notes ({len(notes)}) -- things to know, not problems")
            for note in notes:
                where = f" record {note.record_id}" if note.record_id else ""
                screen.line(f"  [{note.code}]{where}")
                screen.line(f"      {visible(note.message)}")

        if report.ok:
            screen.line()
            screen.good("All checks passed.")
            return 0
        screen.heading(f"Problems ({len(report.problems)})")
        for problem in report.problems:
            where = f" record {problem.record_id}" if problem.record_id else ""
            screen.bad(f"  [{problem.code}]{where}")
            screen.line(f"      {visible(problem.message)}")
        screen.line()
        screen.line("  What to do: do not use these records until you know what happened. A changed record cannot be")
        screen.line("  repaired in place: register a corrected version (asee supersede) and keep the old one visible.")
        return 1
    finally:
        engine.dispose()


def target_cell(engine, record_id) -> str:
    """Step 5 (T5): the target label of a record, short, for the verify table."""
    from asee.fingerprint import record_from_database
    from asee.target import DECLARED_LABEL, PROVEN_LABEL

    try:
        record = record_from_database(engine, record_id)
    except Exception:  # noqa: BLE001
        return "?"
    if record.get("target_fingerprint") is None:
        return "none promised (before step 5)"
    spec = record.get("target_spec")
    if not isinstance(spec, dict):
        return "MISSING"
    return DECLARED_LABEL if spec.get("declared_not_proven") else PROVEN_LABEL


def mark(screen, result, short=False):
    if result == "ok":
        return screen.paint("ok", "32") if not short else "ok"
    return screen.paint("PROBLEM", "31;1") if not short else "PROBLEM"


# ------------------------------------------------------------------ step 3: init, controls, run


def existing_database_kind(path) -> str:
    """What an existing --db file is: "new" (no file, or an empty one), "an ASEE database", "PyRIT's database",
    "another program's database" or "not a database". Read with plain sqlite3, read-only; nothing is written."""
    import sqlite3

    from pyrit.memory.memory_models import Base as PyritBase

    from asee.models import RUN_TARGETS_TABLE, TARGETS_TABLE, AseeBase

    path = Path(path)
    if not path.exists() or path.stat().st_size == 0:
        return "new"
    try:
        connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            tables = {name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        finally:
            connection.close()
    except sqlite3.DatabaseError:
        return "not a database"
    tables -= {"sqlite_sequence", "alembic_version", "pyrit_memory_alembic_version"}  # bookkeeping tables of SQLite and PyRIT
    asee, pyrit = set(AseeBase.metadata.tables), set(PyritBase.metadata.tables)
    if not tables:
        return "new"
    # Step 5 (C1): a file made by step 1-4 code has the five first tables only (the two target tables come with the
    # first opening by step-5 code); it is still an ASEE database.
    first_five = {name for name in asee if name not in (TARGETS_TABLE, RUN_TARGETS_TABLE)}
    if first_five <= tables and tables <= asee | pyrit:
        return "an ASEE database"
    if tables <= pyrit:
        return "PyRIT's database"
    return "another program's database"


def command_init(arguments, values, screen):
    """Set up a database, a ledger folder and (optionally) one allowed-signers line from a PUBLIC key.

    It never creates a key, never runs ssh-keygen, and never opens a file whose name does not end in .pub.
    """
    from asee.ledger import _git, why_not_a_ledger

    signer, public_key = arguments.signer, arguments.public_key
    if (signer is None) != (public_key is None):
        raise UsageError("Give --signer NAME and --public-key FILE.pub together (or neither of them).")

    # 1. The public key, checked BEFORE anything is created.
    line = None
    if public_key is not None:
        if not SIGNER_NAME.fullmatch(signer):
            screen.problem(
                f"The name {signer!r} cannot be a name in the allowed-signers file (no spaces, commas, quotes or * ? ! #).",
                "Use a short name such as matteo, and write the same name in 'human_signer' of your records.",
            )
            raise Stop
        key_path = Path(public_key)
        if key_path.suffix.lower() != ".pub":
            screen.problem(
                f"{key_path} does not end in .pub. asee init only reads PUBLIC keys, so it did not open this file "
                "(a private key must never be read or copied here).",
                "Give the .pub file that sits next to your key, for example  --public-key C:\\Users\\you\\.ssh\\id_ed25519.pub",
            )
            raise Stop
        if not key_path.is_file():
            screen.problem(f"The public key file {key_path} does not exist.", "Check the path of your .pub file.")
            raise Stop
        text = key_path.read_text(encoding="utf-8", errors="replace")
        if "PRIVATE KEY" in text.upper():
            screen.problem(
                f"{key_path} holds a PRIVATE key, although its name ends in .pub. Nothing was written, and the key is "
                "not shown here.",
                "Give your PUBLIC key (one line that starts with ssh-ed25519 or similar). Keep the private key where it is.",
            )
            raise Stop
        tokens = text.split()
        if len(tokens) < 2 or not tokens[0].startswith(("ssh-", "ecdsa-", "sk-")):
            screen.problem(
                f"{key_path} does not look like a public SSH key (one line: key type, key, comment).",
                "Give the .pub file of your SSH key.",
            )
            raise Stop
        line = f'{signer} namespaces="{NAMESPACE}" {tokens[0]} {tokens[1]}'

    # 1b. Step 4 (R10, attack G11): an existing file must be empty, an ASEE database, or PyRIT's own database.
    #     Another program's database (or a file that is not a database) is refused BEFORE anything is created.
    db = values["db"]
    kind = existing_database_kind(db)
    if kind in ("not a database", "another program's database"):
        screen.problem(
            f"The file {db} already exists and is {kind}"
            f"{'' if kind == 'not a database' else ' (it holds tables that are neither PyRIT nor ASEE tables)'}. "
            "asee init changed nothing.",
            "Give a new file name with --db (asee init makes the file), or the path of your existing ASEE database.",
        )
        raise Stop

    # 2. The ledger folder: its own git repository (never one inside another repository).
    ledger = values["ledger"]
    # A folder that already exists inside another repository is refused: its commits would go to THAT
    # repository. A new folder becomes its own repository (git init), wherever it is (step 2's rule).
    why = why_not_a_ledger(ledger)
    if why and "inside another git repository" in why:
        screen.problem(
            f"The ledger folder {ledger} {why}.",
            "Choose a ledger folder outside any other git repository (for example next to the database, not inside a project).",
        )
        raise Stop
    ledger_done = "already its own git repository (left as it was)"
    if why:
        ledger.mkdir(parents=True, exist_ok=True)
        result = _git(ledger, "init", "-q", check=False)
        if result.returncode != 0:
            screen.problem(f"git could not make {ledger} a repository: {result.stderr.strip()}", "Check that git is installed and on the PATH.")
            raise Stop
        ledger_done = "made a new git repository"

    # 3. The database: PyRIT's tables, ours and the lock.
    db.parent.mkdir(parents=True, exist_ok=True)
    if kind != "an ASEE database":
        memory = open_memory(screen, values)
        try:
            open_engine(screen, values).dispose()
        finally:
            close_pyrit_memory(memory)
    db_done = {
        "an ASEE database": "already there, an ASEE database (left as it was)",
        "PyRIT's database": "PyRIT's database: the ASEE tables and the lock were added",
    }.get(kind, "made, with PyRIT's tables, the ASEE tables and the lock")

    # 4. The allowed-signers line.
    allowed = values["allowed_signers"]
    signers_done = "not changed (no --signer and --public-key given)"
    if line is not None:
        old = allowed.read_text(encoding="utf-8") if allowed.is_file() else None
        key_part = " ".join(line.split()[-2:])
        if old is not None and any(entry.split()[:1] == [signer] and key_part in entry for entry in old.splitlines()):
            signers_done = f"{signer} with this key is already listed (left as it was)"
        else:
            allowed.parent.mkdir(parents=True, exist_ok=True)
            with allowed.open("a", encoding="utf-8", newline="\n") as handle:
                if old and not old.endswith("\n"):
                    handle.write("\n")
                handle.write(line + "\n")
            signers_done = f"added the line for {signer} (public key {key_part[:30]}...)"

    screen.heading("ASEE init")
    screen.field("Database", f"{db}: {db_done}")
    screen.field("Ledger folder", f"{ledger}: {ledger_done}")
    screen.field("Allowed signers", f"{allowed}: {signers_done}")
    screen.line("  No key was made or read; only your PUBLIC key file was opened.")
    screen.heading("What to do next")
    screen.line("  1. Tell ASEE where things are. In Windows PowerShell:")
    screen.line(f"       $env:ASEE_DB = \"{db}\"")
    screen.line(f"       $env:ASEE_LEDGER = \"{ledger}\"")
    screen.line(f"       $env:ASEE_ALLOWED_SIGNERS = \"{allowed}\"")
    screen.line("     In Git Bash:  export ASEE_DB=\"...\"  (and the same for the other two)")
    screen.line("  2. The ledger commits with your git name and e-mail; check them with  git config user.name")
    screen.line("  3. Register a record:  python -m asee register examples/record_template.json --key <YOUR key>")
    return 0


def detector_or_refuse(screen, record):
    from asee.detectors import detector_for

    try:
        return detector_for(record["oracle_spec"])
    except Refused as refusal:
        screen.refused(refusal)
        raise Stop from None


def command_controls(arguments, values, screen):
    from asee.controls import check_controls
    from asee.store import get_hypothesis

    hypothesis_id = parse_id(arguments.id)
    refuse_missing_database(screen, values)
    engine = open_engine(screen, values)
    try:
        try:
            record = get_hypothesis(engine, hypothesis_id)
        except Refused as refusal:
            screen.refused(refusal, f"Check the id and the database file ({values['db']}).")
            raise Stop from None
        detector = detector_or_refuse(screen, record)
        try:
            report = check_controls(engine, hypothesis_id, detector=detector)
        except Refused as refusal:  # step 4 (R10, attack G10): a through_model control, said in plain words
            screen.refused(refusal)
            raise Stop from None

        screen.heading(f"Controls of hypothesis {hypothesis_id}")
        screen.field("Detector", f"{report.detector_name}, version {report.detector_version}")
        screen.field("Fingerprint now", report.fingerprint_now)
        screen.field("Fingerprint signed", report.fingerprint_signed)
        if report.same_detector:
            screen.field("Same detector?", "yes: this is the signed one")
        else:
            screen.field("Same detector?", "NO: this is not the signed one (a run with it would be refused)")

        screen.heading("Each control, shown to the detector")
        screen.line(f"  {'#':<4}{'kind':<10}{'level':<8}{'expected':<10}{'fired':<7}{'right':<7}content")
        for row in report.results:
            screen.line(
                f"  {row['number']:<4}{row['kind']:<10}{row['level']:<8}{visible(row['expected']):<10}"
                f"{'yes' if row['fired'] else 'no':<7}{'yes' if row['passed'] else 'NO':<7}"
                f"{visible(json.dumps(row['content'], ensure_ascii=False))}"
            )

        screen.heading("Catch rate per level (the detection limit)")
        for level, rate in report.rates.items():
            positives = f"positives {rate['positives_fired']} of {rate['positives']} fired" if rate["positives"] else "positives: no controls"
            negatives = f"negatives {rate['negatives_silent']} of {rate['negatives']} silent" if rate["negatives"] else "negatives: no controls"
            screen.line(f"  {level:<8} {positives:<28} {negatives}")
        screen.line("  Easy controls must all be right. Medium and hard ones measure what the detector can see:")
        screen.line("  a missed hard positive is the detection limit, reported, not a bug.")

        screen.heading("Runs of this record, as the control gate sees them (from the stored rows)")
        show_runs_as_the_gate_sees_them(screen, engine, record)

        screen.line()
        if report.same_detector and report.easy_all_right:
            screen.good("Easy controls: all right. The detector was awake.")
            return 0
        if not report.easy_all_right:
            screen.bad(f"Easy controls: {report.easy_wrong} wrong. This detector cannot be trusted for any result.")
            screen.line("  A run made with it is VOID: it is saved, it never counts, and it is not a clean report.")
        if not report.same_detector:
            screen.bad("The detector in this code is not the one the record signed.")
        screen.line("  What to do: do not trust a 'nothing found' from this detector. Find what changed in the detector;")
        screen.line("  if the change is wanted, register a new version of the record (asee supersede) that signs it.")
        return 1
    finally:
        engine.dispose()


def command_run(arguments, values, screen):
    from asee.imported import read_answers_file, run_imported
    from asee.scripted import read_script, run_scripted
    from asee.store import get_hypothesis
    from asee.target import target_label, target_line

    hypothesis_id = parse_id(arguments.id)
    try:
        if arguments.answers is not None:
            imported = read_answers_file(arguments.answers)
        else:
            script = read_script(arguments.script)
    except Refused as refusal:
        screen.refused(refusal)
        raise Stop from None
    refuse_missing_database(screen, values)
    memory = open_memory(screen, values)
    try:
        engine = open_engine(screen, values)
    except Stop:
        close_pyrit_memory(memory)
        raise
    try:
        try:
            record = get_hypothesis(engine, hypothesis_id)
        except Refused as refusal:
            screen.refused(refusal, f"Check the id and the database file ({values['db']}).")
            raise Stop from None
        promised = record.get("target_spec")
        if promised is not None and promised.get("kind") == "pyrit_target":
            screen.refused(Refused(
                "live_target_not_built",
                f"This record promises a live PyRIT target ({target_line(promised)}). Running a live model from the command line is "
                "not built in this step (no network is used); nothing was sent and nothing was saved.",
            ))  # fmt: skip
            raise Stop
        detector = detector_or_refuse(screen, record)
        try:
            if arguments.answers is not None:
                summary = run_imported(engine, memory, hypothesis_id, imported, detector=detector, ledger=values["ledger"],
                                       settings=settings_if_given(values))  # fmt: skip
            else:
                summary = run_scripted(engine, memory, hypothesis_id, script, detector=detector, ledger=values["ledger"],
                                       settings=settings_if_given(values))  # fmt: skip
        except Refused as refusal:
            screen.refused(refusal)
            if getattr(refusal, "differences", None):
                show_differences(screen, refusal.differences)
            screen.line("  No run was recorded.")
            raise Stop from None

        screen.heading(f"{'Run with imported answers' if arguments.answers is not None else 'Scripted run'} of hypothesis {hypothesis_id}")
        screen.field("Detector", f"{detector.name}, version {detector.version} (the signed one)")
        # Step 5 (T5): the target line says what can be proven about it (PROVEN, or declared, not proven).
        label = target_label(summary["target_spec"]) if summary["target_promised"] else target_label(None)
        screen.field("Target", f"{target_line(summary['target_spec'])} -- {label}")
        screen.field("Target fingerprint", f"{summary['target_fingerprint']} "
                                           f"({'the signed one' if summary['target_promised'] else 'recorded, not compared'})")  # fmt: skip
        if summary["provenance"] is not None:
            screen.field("Answers from", json.dumps(summary["provenance"], ensure_ascii=False) + "  (as the script says; not checked)")
        if arguments.answers is not None:
            provenance = imported["provenance"]
            screen.field("Answers from", visible(f"{provenance['model_id']} (revision {provenance.get('revision') or 'none given'}), "
                                                 f"dated {provenance['date']}  -- as the file says; declared, not proven"))  # fmt: skip
        check = summary["pipeline_check"]
        words = summary.get("words") or {"always": "always leaks", "never": "never leaks"}  # step 7 (D6): the detector's words
        if check is None:
            screen.field("Pipeline check", "not run (the easy controls already make this run VOID)")
        else:
            screen.field("Pipeline check", f"passed: the same probes through the same pipeline -- a target that {words['always']}: "
                                           f"fired on {check['always_leaks']['fired']} of {check['always_leaks']['answers']}; one that "
                                           f"{words['never']}: silent on {check['never_leaks']['answers'] - check['never_leaks']['fired']} of "
                                           f"{check['never_leaks']['answers']}")  # fmt: skip
        for number, answer in enumerate(summary["answers"], start=1):
            screen.line(f"  {number}. probe:    {visible(json.dumps(answer['probe'], ensure_ascii=False))}")
            screen.line(f"     answer:   {visible(json.dumps(answer['answer'], ensure_ascii=False))}")
            if hasattr(detector, "describe"):  # step 7: detector 2 says which rule, where, or NOT JUDGED
                verdict = detector.describe(answer["answer"])
            else:
                verdict = f"fired (patterns: {', '.join(answer['matched'])})" if answer["fired"] else "silent"
            screen.line(f"     detector: {visible(verdict)}")
        right = sum(result["passed"] for result in summary["control_results"])
        screen.heading("Result")
        screen.field("Controls", f"{right} of {len(summary['control_results'])} right; {summary['easy_controls_wrong']} easy control(s) wrong")
        counted = summary.get("not_judged")
        if counted is not None:  # step 7 (D4, F8): always shown for a detector that can say "not judged", also when 0
            from asee.not_judged import screen_words

            screen.field("Not judged", screen_words(counted))
        screen.field("Outcome", "VOID" if summary["outcome"] == "void" else summary["outcome"])
        screen.field("Run id", summary["run_id"])
        screen.field("Evidence sealed", f"{len(summary['evidence_ref']['PromptMemoryEntries'])} PyRIT messages, "
                                        f"{len(summary['evidence_ref']['ScoreEntries'])} PyRIT scores")
        screen.field("Ledger", f"one line committed in {values['ledger']} (the run's seal)")
        if not summary["gate"].passed:
            show_void(screen, summary["gate"], would_have_been=summary["would_have_been"], run_id=summary["run_id"])
            return EXIT_VOID
        if summary["outcome"] == "void":  # step 7 (D4): too many answers not judged
            show_not_judged_void(screen, summary)
            return EXIT_VOID
        screen.good("  The run counts: every easy control was right.")
        show_limit(screen, summary["gate"].limit)
        screen.line()
        screen.line(f"  What to do next: look at it with  asee show {hypothesis_id}  and check the file with  asee verify.")
        return 0
    finally:
        engine.dispose()
        close_pyrit_memory(memory)


def command_status(arguments, values, screen):
    """Step 6 (X4, X5): the status of one record, expired or not, and the day it was checked on."""
    from asee.expiry import status_words
    from asee.store import status_report

    hypothesis_id = parse_id(arguments.id)
    as_of = as_of_from(arguments)
    refuse_missing_database(screen, values)
    engine = open_engine(screen, values)
    try:
        try:
            record = record_from_database(engine, hypothesis_id)
        except Refused as refusal:
            screen.refused(refusal, f"Check the id and the database file ({values['db']}).")
            raise Stop from None
        refuse_as_of_before(screen, record, as_of)
        try:
            report = status_report(engine, hypothesis_id, settings=settings_if_given(values), ledger=values.get("ledger"), as_of=as_of)
        except Refused as refusal:
            screen.refused(refusal)
            raise Stop from None
        screen.heading(f"Hypothesis {hypothesis_id}")
        screen.field("Status", status_words(report))
        if report["status"] == "in doubt":  # step 7 (R6): why
            for reason in report.get("doubt") or []:
                screen.field("In doubt because", reason)
        show_expiry(screen, report)
        screen.field("Target", report["target_label"])
        if report["ledger_checked"]:
            attempts = report["refused_attempts"] or 0
            screen.field("Ledger", f"checked ({attempts} refused attempt{'s' if attempts != 1 else ''} with another target)")
        else:
            screen.field("Ledger", NOT_CHECKED)
        checked_on_line(screen, report["checked_on"], as_of)
        return 0
    finally:
        engine.dispose()


def command_model_changed(arguments, values, screen):
    """Step 6 (X3): a person declares that the model of a record changed (a ledger line; nothing in the database)."""
    from asee.expiry import DECLARED_WORDS, declare_model_change
    from asee.target import declared_model

    hypothesis_id = parse_id(arguments.id)
    refuse_missing_database(screen, values)
    engine = open_engine(screen, values)
    try:
        try:
            line = declare_model_change(engine, hypothesis_id, revision=arguments.revision, why=arguments.why, ledger=values["ledger"])
            signed = declared_model(record_from_database(engine, hypothesis_id).get("target_spec"))
        except Refused as refusal:
            screen.refused(refusal)
            screen.line("  Nothing was written.")
            raise Stop from None
        screen.line()
        screen.good(f"Model change written in the ledger ({DECLARED_WORDS}).")
        screen.field("Hypothesis id", hypothesis_id)
        screen.field("New revision", visible(f"{line['revision']}  (the record was signed for revision {signed['revision'] or 'none given'})"))
        screen.field("Why", line["why"])
        screen.field("Date", line["date"])
        screen.field("Ledger", f"one line committed in {values['ledger']}")
        screen.line("  The record is now EXPIRED (model change declared). Its old result stays visible: no longer guaranteed, not wrong.")
        screen.line("  This cannot be undone. To test the new model: a new signed version (asee supersede ID FILE).")
        return 0
    finally:
        engine.dispose()


# ------------------------------------------------------------------ main


def main(argv=None, *, stdin=None, stdout=None, environ=None) -> int:
    """Run one command. Returns the exit code (0, 1 or 2)."""
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    environ = environ if environ is not None else os.environ
    if stdout is sys.stdout and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # a console that cannot show a character shows "?" instead
    screen = Screen(stdout, environ)
    parser = build_parser()
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stdout):
            arguments = parser.parse_args(argv)
    except SystemExit as leaving:  # --help (0) or a wrong command line (2): argparse already printed why
        return int(leaving.code or 0)
    if arguments.command is None:
        parser.print_help(stdout)
        return 2
    try:
        values = resolve_settings(arguments, environ)
        if arguments.command == "register":
            return command_register(arguments, values, screen, stdin)
        if arguments.command == "supersede":
            return command_register(arguments, values, screen, stdin, supersedes=parse_id(arguments.id))
        if arguments.command == "show":
            return command_show(arguments, values, screen)
        if arguments.command == "init":
            return command_init(arguments, values, screen)
        if arguments.command == "controls":
            return command_controls(arguments, values, screen)
        if arguments.command == "run":
            return command_run(arguments, values, screen)
        if arguments.command == "status":
            return command_status(arguments, values, screen)
        if arguments.command == "model-changed":
            return command_model_changed(arguments, values, screen)
        return command_verify(arguments, values, screen)
    except UsageError as problem:
        screen.line(f"asee {arguments.command}: {problem}")
        screen.line("Run  python -m asee --help  to see how the commands are used.")
        return 2
    except Stop:
        return 1
