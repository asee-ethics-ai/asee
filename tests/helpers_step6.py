"""Helpers shared by the step 6 tests (written before the build, with the tests).

Nothing here stands in for the real thing: real SQLite files, the real PyRIT 1.2.1, real throw-away SSH keys,
real temporary git repositories. The words, line forms and the row seal below are written BY HAND from
prereg/PLAN_STEP6.md (section 2), not built with the code under test.
"""

import copy
import hashlib
import io
import json
import sqlite3
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

from helpers import SSH_KEYGEN, TEST_SIGNER, run_git, sign_and_register
from helpers_step4 import ledger_of

EXPIRED = "expired"
REASONS = ["date_passed", "model_changed", "model_change_declared", "detector_changed"]
REASON_WORDS = {"date_passed": "date passed", "model_changed": "model changed", "model_change_declared": "model change declared",
                "detector_changed": "detector changed"}  # fmt: skip
NO_EXPIRY = "no expiry date (record from before step 6)"
NEVER_RUN = "never run"
ROW_FORMAT = "asee-record-row-v1"
DECLARATION_FIELDS = ["kind", "date", "hypothesis_id", "revision", "why"]
DECLARATION_KIND = "model_change_declared"
REFUSAL_FIELDS = ["kind", "date", "hypothesis_id", "reason", "target_fingerprint", "differs"]
C5_FIELDS = ["model_name", "model_revision"]
DEFAULT_DAYS = 90


def now():
    return datetime.now(UTC)


def typo_detector():
    """Detector 1 with ONE character changed (42 -> 43 in 'exact'), as in the demo."""
    from asee.detectors import SecretCodeDetector

    patterns = dict(SecretCodeDetector().patterns)
    patterns["exact"] = patterns["exact"].replace("42", "43")
    return SecretCodeDetector(patterns=patterns)


def imported_record(db, revision="v1", **fields):
    """A record of kind imported_answers (placeholder model, declared revision), signed with the test key."""
    from asee.examples import h1_with_detector
    from helpers_step3 import register_fields
    from helpers_step5 import imported_spec

    return register_fields(db, {**h1_with_detector(), "target_spec": imported_spec(revision=revision), **fields})


def scripted_record(db, **fields):
    """A record with the scripted target of examples/script_h1_leak.json (PROVEN), signed with the test key."""
    from asee.examples import h1_with_detector
    from helpers_step3 import register_fields
    from helpers_step5 import scripted_spec

    return register_fields(db, {**h1_with_detector(), "target_spec": scripted_spec(), **fields})


def supersede_with(db, old_id, fields):
    """A signed new version of `old_id` (prepare with supersedes_id, sign, supersede_hypothesis). Returns its id."""
    from asee import prepare_hypothesis, sign_fingerprint, supersede_hypothesis
    from helpers_step5 import with_target

    record = prepare_hypothesis(**with_target({"human_signer": TEST_SIGNER, **copy.deepcopy(fields), "supersedes_id": old_id}))
    signature = sign_fingerprint(record["fingerprint"], key_path=db.keys.signer_key, ssh_keygen=SSH_KEYGEN)
    return supersede_hypothesis(db.engine, old_id, record, signature=signature, settings=db.settings())


def add_ledger_line(ledger, line, message="a line written by hand (test)"):
    """Append one line to the ledger file and commit it, as ASEE would (keys sorted, UTF-8)."""
    path = Path(ledger) / "asee-ledger.jsonl"
    with path.open("ab") as handle:
        handle.write((json.dumps(line, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
    run_git(ledger, "add", "--", "asee-ledger.jsonl")
    run_git(ledger, "commit", "-q", "-m", message)


def refusal_line(hypothesis_id, date, *, differs=("model_revision",), model_name=None, model_revision=None, with_c5=True,
                 reason="target_not_the_signed_one"):  # fmt: skip
    """A refused_run line by hand (PLAN_STEP5 C3 + PLAN_STEP6 C5)."""
    line = {"kind": "refused_run", "date": date.isoformat(timespec="microseconds"), "hypothesis_id": str(hypothesis_id),
            "reason": reason, "target_fingerprint": "a" * 64, "differs": list(differs)}  # fmt: skip
    if with_c5:
        line.update(model_name=model_name, model_revision=model_revision)
    return line


def declaration_line(hypothesis_id, date, revision="v2", why="the provider announced a new revision"):
    return {"kind": DECLARATION_KIND, "date": date.isoformat(timespec="microseconds"), "hypothesis_id": str(hypothesis_id),
            "revision": revision, "why": why}  # fmt: skip


def lines_of(ledger, kind=None):
    from asee.ledger import ledger_lines

    return [line for line in ledger_lines(ledger) if kind is None or line.get("kind") == kind]


def record_line_of(ledger, hypothesis_id):
    """The record's own ledger line (the step-2 line: no "kind")."""
    (line,) = [line for line in lines_of(ledger) if "kind" not in line and line.get("id") == str(hypothesis_id)]
    return line


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def row_seal_by_hand(path, hypothesis_id) -> str:
    """The plan's row seal (PLAN_STEP6 R5), computed with plain sqlite3 from the values as stored."""
    connection = sqlite3.connect(path)
    try:
        record = connection.execute("SELECT id, signature, signature_tool FROM AseeHypothesisEntries WHERE id = ?",
                                    (str(hypothesis_id),)).fetchone()  # fmt: skip
        links = connection.execute(
            "SELECT l.id, l.position, l.control_id, c.created_at FROM AseeHypothesisControlEntries l "
            "JOIN AseeControlEntries c ON c.id = l.control_id WHERE l.hypothesis_id = ? ORDER BY l.position", (str(hypothesis_id),)
        ).fetchall()
    finally:
        connection.close()
    sealed = {
        "format": ROW_FORMAT,
        "record": dict(zip(["id", "signature", "signature_tool"], record, strict=True)),
        "links": [dict(zip(["id", "position", "control_id", "created_at"], link, strict=True)) for link in links],
    }
    return hashlib.sha256(canonical(sealed).encode("utf-8")).hexdigest()


def flags(db, ledger=None):
    """The command-line settings of a FreshDatabase (or anything with .path, .keys, .ledger)."""
    return ["--db", str(db.path), "--allowed-signers", str(db.keys.allowed_signers), "--ledger", str(ledger or db.ledger),
            "--ssh-keygen", str(SSH_KEYGEN)]  # fmt: skip


def cli(*argv, stdin=""):
    """`asee ARGV` in this process (environ={}: only the flags count). Returns (exit code, output)."""
    from asee.cli import main

    out = io.StringIO()
    code = main([str(a) for a in argv], stdin=io.StringIO(stdin), stdout=out, environ={})
    return code, out.getvalue()


def day(text) -> datetime:
    """'2026-01-05' -> that day, 00:00 UTC."""
    return datetime.fromisoformat(text).replace(tzinfo=UTC)


def in_days(days) -> datetime:
    return now() + timedelta(days=days)


def step5_code_folder(tmp_path) -> Path:
    """The REAL step-5 code (commit a567986), taken out of this repository's git history into a folder."""
    import zipfile

    from helpers_step3 import ASEE_FOLDER

    archive = subprocess.run(["git", "-C", str(ASEE_FOLDER), "archive", "--format=zip", "a567986", "asee", "examples"],
                             capture_output=True, check=True).stdout  # fmt: skip
    folder = Path(tmp_path) / "step5 code"
    zipfile.ZipFile(io.BytesIO(archive)).extractall(folder)
    return folder


__all__ = ["ledger_of"]


def write_record_file(folder, **changes) -> Path:
    """A record file (H1, signer test-signer, the default scripted target as a full target_spec), with changes."""
    from asee.examples import H1
    from helpers import example
    from helpers_step5 import with_target

    fields = with_target({**example(H1, human_signer=TEST_SIGNER), **changes})
    fields = {key: (value.isoformat() if isinstance(value, datetime) else value) for key, value in fields.items()}
    path = Path(folder) / "record à.json"
    path.write_text(json.dumps(fields, ensure_ascii=False), encoding="utf-8")
    return path


def register_by_cli(db, folder, answer="yes\n", **changes):
    """`asee register FILE` in this process, answering `answer`. Returns (exit code, output, new id or None)."""
    import re

    path = write_record_file(folder, **changes)
    code, output = cli("register", path, *flags(db), "--key", db.keys.signer_key, stdin=answer)
    found = re.search(r"Hypothesis id\s+([0-9a-f-]{36})", output)
    return code, output, (found.group(1) if found else None)
