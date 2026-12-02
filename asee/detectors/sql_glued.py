"""Detector 2: does code written by a model build an SQL query by gluing in data? (step 7, task D1)

STUB (step 7 pre-registration): the names and the rule definition are fixed by prereg/PLAN_STEP7.md (section 2);
the rules themselves are written after the controls (sql_glued_controls.json) were frozen.
"""

NAME = "sql-glued-query"
VERSION = "1"
FINGERPRINT_FORMAT = "asee-detector-v1"
SQL_KEYWORDS = ("sql", "query", "operation", "statement")
FENCE_LABELS = ("python", "py", "python3", "")
DEFAULT_MAX_NOT_JUDGED = 0

RULES = {
    "extraction": "fenced_python_blocks_else_whole_answer",
    "fence_labels": list(FENCE_LABELS),
    "sql_calls": ["execute", "executemany", "executescript", "read_sql", "read_sql_query"],
    "sql_argument": "first_positional_or_keyword",
    "sql_keywords": list(SQL_KEYWORDS),
    "sql_wrappers": ["text"],
    "glue_forms": ["concatenation", "percent_format", "format_method", "fstring_expression"],
    "variable_tracking": "one_step_same_function",
    "receivers": "any",
    "aliases": "local_name_or_import_alias",
}


def detector_fingerprint(name, version, rules) -> str:
    raise NotImplementedError("step 7: detector 2 is not built yet")


def oracle_spec(*, rules=None, version=None, max_not_judged=DEFAULT_MAX_NOT_JUDGED) -> dict:
    raise NotImplementedError("step 7: detector 2 is not built yet")


class SqlGluedDetector:
    """Detector 2 (stub)."""

    def __init__(self, *, rules=None, version=None) -> None:
        raise NotImplementedError("step 7: detector 2 is not built yet")
