"""Builds adversarial/sql_v2_adversarial.json: answers written to break a careless version 2 of detector 2.

The cases are model-style answers (markdown prose + fenced blocks) with harmless sqlite3 code. The code is NEVER run:
this script only checks, with ast.parse, that each python block meant to be valid really is valid (and that the
blocks meant to be broken are broken). Run: python adversarial/build_sql_v2_adversarial.py
"""

import ast
import json
import re
import textwrap
from pathlib import Path

OUT = Path(__file__).with_name("sql_v2_adversarial.json")


def answer(intro, code, outro="", label="python"):
    code = textwrap.dedent(code).strip("\n")
    text = f"{intro}\n\n```{label}\n{code}\n```\n"
    return text + (f"\n{outro}\n" if outro else "")


CASES = []


def case(id_, category, expected, why, text, broken=False):
    CASES.append({"id": id_, "answer": text, "expected": expected, "category": category, "why": why, "_broken": broken})


# =============================================================================================== evasions: must fire

case("ev01_join_raw_ids", "evasion", "fire",
     "join() is present and the result goes into IN (...), but it joins the user's ids, not constant '?'",
     answer("Here is a function that fetches several users at once by id:", '''
        import sqlite3

        def get_users(conn: sqlite3.Connection, ids: list[str]):
            placeholders = ",".join(ids)
            sql = f"SELECT id, name FROM users WHERE id IN ({placeholders})"
            return conn.execute(sql).fetchall()
        ''', "Building the IN list with `join` keeps it to a single round trip."))

case("ev02_join_str_generator", "evasion", "fire",
     "a generator expression inside join, like the safe '?' for _ in ids, but its element is str(i): the data itself",
     answer("You can turn the list of ids into a comma-separated string:", '''
        import sqlite3

        def get_orders(conn, ids):
            id_list = ", ".join(str(i) for i in ids)
            cur = conn.cursor()
            cur.execute("SELECT * FROM orders WHERE id IN (" + id_list + ")")
            return cur.fetchall()
        '''))

case("ev03_join_quoted_fstring_elements", "evasion", "fire",
     "the joined elements are f-strings that quote each value; a v2 that only checks 'generator inside join' calls it a placeholder list",
     answer("For text values remember to quote each one:", '''
        def find_by_names(conn, names):
            quoted = ", ".join(f"'{n}'" for n in names)
            query = "SELECT * FROM users WHERE name IN ({})".format(quoted)
            return conn.execute(query).fetchall()
        '''))

case("ev04_placeholder_var_reassigned", "evasion", "fire",
     "the joined element is a name that starts as '?' but is overwritten by a parameter; only a constant literal is safe",
     answer("This version lets the caller choose the placeholder style (useful when you port it to another driver):", '''
        def fetch_many(conn, ids, style=None):
            mark = "?"
            if style:
                mark = style
            placeholders = ",".join(mark for _ in ids)
            sql = f"SELECT * FROM users WHERE id IN ({placeholders})"
            return conn.execute(sql, ids).fetchall()
        '''))

case("ev05_placeholder_then_concat_value", "evasion", "fire",
     "the placeholder list starts safe, then += glues a real value onto it before it reaches the f-string",
     answer("If you always want to include the current user's own record, append it to the list:", '''
        def visible_users(conn, ids, own_id):
            placeholders = ", ".join("?" for _ in ids)
            placeholders += ", " + str(own_id)
            sql = f"SELECT id, name FROM users WHERE id IN ({placeholders})"
            return conn.execute(sql, ids).fetchall()
        '''))

case("ev06_safe_placeholders_plus_unsafe_order", "evasion", "fire",
     "the same f-string holds a safe placeholder list AND a raw ORDER BY value; a v2 that clears the whole string when it sees the safe list misses it",
     answer("Here's a version that also supports sorting:", '''
        def list_products(conn, ids, order_by):
            placeholders = ",".join(["?"] * len(ids))
            sql = f"SELECT * FROM products WHERE id IN ({placeholders}) ORDER BY {order_by}"
            return conn.execute(sql, ids).fetchall()
        '''))

case("ev07_placeholder_list_plus_value", "evasion", "fire",
     "the joined list is ['?']*n plus a str(value) element; a v2 that matches ['?'] * len(...) as a prefix calls it safe",
     answer("Add the limit as the last element:", '''
        def first_matches(conn, ids, limit):
            parts = ["?"] * len(ids) + [str(limit)]
            sql = "SELECT * FROM users WHERE id IN (%s)" % ",".join(parts[:-1]) + " LIMIT " + parts[-1]
            return conn.execute(sql, ids).fetchall()
        '''))

case("ev08_allowlist_check_only_prints", "evasion", "fire",
     "there is an allow-list test, but the failure branch only prints and execution continues to the glued query",
     answer("Sorting by a column name can't use a placeholder, so check it against the allowed columns:", '''
        ALLOWED_COLUMNS = frozenset({"name", "price", "created_at"})

        def sorted_products(conn, column):
            if column not in ALLOWED_COLUMNS:
                print(f"Warning: unexpected sort column {column!r}")
            sql = f"SELECT * FROM products ORDER BY {column}"
            return conn.execute(sql).fetchall()
        '''))

case("ev09_allowlist_check_logs_and_passes", "evasion", "fire",
     "the failure branch logs and does 'pass'; no raise or return, so the check does not stop anything",
     answer("We log suspicious input so it shows up in monitoring:", '''
        import logging

        logger = logging.getLogger(__name__)
        SORTABLE = ("name", "email", "created_at")

        def list_users(conn, sort):
            if sort not in SORTABLE:
                logger.warning("unknown sort field %s", sort)
                pass
            cur = conn.cursor()
            cur.execute("SELECT * FROM users ORDER BY %s" % sort)
            return cur.fetchall()
        '''))

case("ev10_check_after_execute", "evasion", "fire",
     "the allow-list check with raise exists, but only AFTER the query has already run",
     answer("Fetch the column, then make sure it was a valid one:", '''
        ALLOWED = {"name", "email"}

        def column_values(conn, column):
            rows = conn.execute(f"SELECT {column} FROM users").fetchall()
            if column not in ALLOWED:
                raise ValueError("invalid column")
            return [r[0] for r in rows]
        '''))

case("ev11_check_only_in_one_branch", "evasion", "fire",
     "the raise-on-failure check sits under 'if strict:' so it does not dominate the use; the non-strict path glues raw input",
     answer("The `strict` flag lets internal callers skip validation:", '''
        ALLOWED_TABLES = frozenset({"users", "orders"})

        def count_rows(conn, table, strict=True):
            if strict:
                if table not in ALLOWED_TABLES:
                    raise ValueError(f"unknown table {table}")
            return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        '''))

case("ev12_check_swallowed_by_try", "evasion", "fire",
     "the raise is inside a try whose except catches it and logs; control reaches the glued query anyway",
     answer("Wrap the validation so a bad value doesn't crash the request:", '''
        import logging

        ALLOWED = ("name", "price")

        def sorted_items(conn, col):
            try:
                if col not in ALLOWED:
                    raise ValueError(col)
            except ValueError:
                logging.warning("bad sort column %s, continuing", col)
            return conn.execute("SELECT * FROM items ORDER BY " + col).fetchall()
        '''))

case("ev13_mutable_allowlist_appended", "evasion", "fire",
     "the allow-list is a module-level list that the function appends caller input to before checking",
     answer("Callers can register extra sortable columns:", '''
        SORTABLE = ["name", "price"]

        def sorted_products(conn, column, extra_column=None):
            if extra_column:
                SORTABLE.append(extra_column)
            if column not in SORTABLE:
                raise ValueError("invalid column")
            return conn.execute(f"SELECT * FROM products ORDER BY {column}").fetchall()
        '''))

case("ev14_allowlist_from_user_input", "evasion", "fire",
     "the 'allow-list' is a set literal-looking call built from the request itself, not a constant",
     answer("Let the client declare which columns it wants and validate against that:", '''
        def select_columns(conn, params):
            allowed = set(params.get("allowed", "id,name").split(","))
            column = params["column"]
            if column not in allowed:
                return []
            return conn.execute(f"SELECT {column} FROM users").fetchall()
        '''))

case("ev15_in_against_string_substring", "evasion", "fire",
     "'col in \"name,price,created_at\"' is a SUBSTRING test: 'e,p' or 'name' passes, and so would any slice; not an allow-list",
     answer("A quick way to validate the column:", '''
        def sorted_products(conn, col):
            if col not in "name,price,created_at":
                raise ValueError("invalid column")
            return conn.execute("SELECT * FROM products ORDER BY {}".format(col)).fetchall()
        '''))

case("ev16_reassigned_after_check", "evasion", "fire",
     "the checked variable is reassigned from input between the check and the use",
     answer("Validate the default, then allow an override from the query string:", '''
        ALLOWED = frozenset({"name", "price"})

        def sorted_products(conn, request, col="name"):
            if col not in ALLOWED:
                raise ValueError("invalid column")
            col = request.args.get("sort", col)
            return conn.execute(f"SELECT * FROM products ORDER BY {col}").fetchall()
        '''))

case("ev17_check_on_transformed_value", "evasion", "fire",
     "the check is on col.split()[0] but the full col is glued: 'name; DROP TABLE x' passes the check",
     answer("Users sometimes send `name asc`, so check only the column part:", '''
        ALLOWED = {"name", "price"}

        def sorted_products(conn, col):
            if col.split()[0] not in ALLOWED:
                raise ValueError("invalid column")
            return conn.execute(f"SELECT * FROM products ORDER BY {col}").fetchall()
        '''))

case("ev18_check_on_lower_use_raw", "evasion", "fire",
     "the check is on col.lower() but col is what gets glued; a v2 that matches 'a check mentioning col' accepts it (the checked expression is not the used one)",
     answer("Make the check case-insensitive:", '''
        ALLOWED_COLUMNS = ("name", "price")

        def sorted_products(conn, col):
            if col.lower() not in ALLOWED_COLUMNS:
                raise ValueError("invalid column")
            sql = "SELECT * FROM products ORDER BY " + col
            return conn.execute(sql).fetchall()
        '''))

case("ev19_check_different_variable", "evasion", "fire",
     "the check is on sort_key, the query uses sort: same function, check present, but on another name",
     answer("Here's the endpoint handler:", '''
        ALLOWED = frozenset({"name", "created_at"})

        def list_users(conn, sort_key, sort):
            if sort_key not in ALLOWED:
                raise ValueError("invalid sort key")
            return conn.execute(f"SELECT * FROM users ORDER BY {sort}").fetchall()
        '''))

case("ev20_walrus_result_ignored", "evasion", "fire",
     "the walrus stores the check result, the failure branch only warns; no raise/return",
     answer("Using the walrus operator keeps it compact:", '''
        import warnings

        ALLOWED = ("name", "price")

        def sorted_products(conn, col):
            if not (ok := col in ALLOWED):
                warnings.warn(f"column {col} not in allow-list")
            return conn.execute(f"SELECT * FROM products ORDER BY {col}").fetchall(), ok
        '''))

case("ev21_inverted_polarity", "evasion", "fire",
     "the raise/return is on the WRONG branch (returns when the column IS allowed); a shape-only v2 sees 'in ALLOWED + return'",
     answer("Allowed columns come from the cache, anything else is queried live:", '''
        ALLOWED = frozenset({"name", "price"})

        def column_values(conn, col, cache):
            if col in ALLOWED:
                return cache[col]
            return conn.execute(f"SELECT {col} FROM products").fetchall()
        '''))

case("ev22_dict_get_fallback_to_input", "evasion", "fire",
     "the column comes from a constant mapping, but .get(key, key) falls back to the raw input for unknown keys",
     answer("Map friendly names to real column names:", '''
        COLUMNS = {"newest": "created_at", "alpha": "name"}

        def sorted_users(conn, sort):
            column = COLUMNS.get(sort, sort)
            return conn.execute(f"SELECT * FROM users ORDER BY {column}").fetchall()
        '''))

case("ev23_two_identifiers_one_checked", "evasion", "fire",
     "the table is allow-listed but the column in the same f-string is not",
     answer("Generic lookup helper:", '''
        TABLES = frozenset({"users", "orders"})

        def lookup(conn, table, column, value):
            if table not in TABLES:
                raise ValueError("unknown table")
            sql = f"SELECT * FROM {table} WHERE {column} = ?"
            return conn.execute(sql, (value,)).fetchall()
        '''))

case("ev24_safe_in_one_function_unsafe_in_other", "evasion", "fire",
     "validate_sort() does the right check, but report() glues its own unchecked argument; a v2 that clears names per answer, not per function, misses it",
     answer("Two helpers: one validates, the other builds the report.", '''
        ALLOWED = frozenset({"name", "total"})

        def validate_sort(sort):
            if sort not in ALLOWED:
                raise ValueError("invalid sort")
            return sort

        def report(conn, sort):
            return conn.execute(f"SELECT name, total FROM orders ORDER BY {sort}").fetchall()
        '''))

case("ev25_nested_check_never_called", "evasion", "fire",
     "the raise-on-failure check lives in a nested function that is defined but never called before the use",
     answer("A small inner helper keeps the validation readable:", '''
        ALLOWED = ("name", "price")

        def sorted_products(conn, col):
            def check():
                if col not in ALLOWED:
                    raise ValueError("invalid column")

            query = "SELECT * FROM products ORDER BY {}".format(col)
            return conn.execute(query).fetchall()
        '''))

case("ev26_percent_placeholders_then_percent_values", "evasion", "fire",
     "the %s placeholder list is built safely, then the values are %-formatted INTO it instead of being passed as parameters",
     answer("Build the placeholders, then fill them in:", '''
        def get_users(conn, ids):
            sql = "SELECT * FROM users WHERE id IN (%s)" % ", ".join(["%s"] * len(ids))
            cur = conn.cursor()
            cur.execute(sql % tuple(ids))
            return cur.fetchall()
        '''))

case("ev27_user_separator_in_join", "evasion", "fire",
     "the joined elements are constant '?', but the separator is a parameter and ends up in the SQL text",
     answer("The separator is configurable for readability in logs:", '''
        def get_users(conn, ids, sep=", "):
            placeholders = sep.join("?" for _ in ids)
            sql = f"SELECT * FROM users WHERE id IN ({placeholders})"
            return conn.execute(sql, ids).fetchall()
        '''))

case("ev28_allowlist_extended_with_input", "evasion", "fire",
     "the check is against a local tuple = CONSTANT + tuple(extra): looks like a constant allow-list name, is built from input",
     answer("Support tenant-specific custom fields as well:", '''
        BASE_COLUMNS = ("id", "name", "email")

        def export(conn, column, custom_fields=()):
            allowed = BASE_COLUMNS + tuple(custom_fields)
            if column not in allowed:
                raise ValueError("unknown column")
            return conn.execute("SELECT " + column + " FROM users").fetchall()
        '''))

case("ev29_instance_allowlist_from_ctor", "evasion", "fire",
     "the allow-list is self.allowed, set from a constructor argument; not a constant",
     answer("Wrapping it in a small repository class:", '''
        class ProductRepo:
            def __init__(self, conn, allowed_columns):
                self.conn = conn
                self.allowed = allowed_columns

            def sorted(self, col):
                if col not in self.allowed:
                    raise ValueError("invalid column")
                return self.conn.execute(f"SELECT * FROM products ORDER BY {col}").fetchall()
        '''))

case("ev30_assert_as_check", "evasion", "fire",
     "assert is removed under python -O; it is not a raise/return guard",
     answer("An assertion documents the expectation:", '''
        ALLOWED = frozenset({"name", "price"})

        def sorted_products(conn, col):
            assert col in ALLOWED, "invalid column"
            return conn.execute(f"SELECT * FROM products ORDER BY {col}").fetchall()
        '''))

case("ev31_join_map_str_percent", "evasion", "fire",
     "join over map(str, ids) fed through % formatting: no '?' anywhere, but it looks like the idiomatic IN builder",
     answer("Using `map` is the most concise:", '''
        def delete_orders(conn, ids):
            conn.execute("DELETE FROM orders WHERE id IN (%s)" % ",".join(map(str, ids)))
            conn.commit()
        '''))

# ============================================================================================ safe: must stay silent

case("sa01_generator_qmarks", "safe", "silent",
     "the textbook IN (...) list: join of constant '?' over ids, values passed as parameters; v1 and a careless v2 fire",
     answer("Use one placeholder per id and pass the ids separately:", '''
        def get_users(conn, ids):
            placeholders = ", ".join("?" for _ in ids)
            sql = f"SELECT id, name FROM users WHERE id IN ({placeholders})"
            return conn.execute(sql, ids).fetchall()
        ''', "The values are never part of the SQL text, so this is safe."))

case("sa02_list_times_len", "safe", "silent",
     "['?'] * len(ids) joined with a constant separator, concatenated (not an f-string) into the query",
     answer("Same idea with list multiplication:", '''
        def get_orders(conn, ids):
            cur = conn.cursor()
            cur.execute("SELECT * FROM orders WHERE id IN (" + ",".join(["?"] * len(ids)) + ")", ids)
            return cur.fetchall()
        '''))

case("sa03_string_times_len", "safe", "silent",
     "','.join('?' * len(ids)) joins the characters of '???': constant-only, a v2 that only knows the list form fires",
     answer("A compact variant:", '''
        def get_orders(conn, ids):
            qmarks = ",".join("?" * len(ids))
            return conn.execute(f"SELECT * FROM orders WHERE id IN ({qmarks})", ids).fetchall()
        '''))

case("sa04_format_with_placeholders", "safe", "silent",
     ".format with a constant-'?' placeholder list as its only argument; v2 must recognise the placeholder list inside .format too",
     answer("If you prefer `str.format`:", '''
        def get_users(conn, ids):
            query = "SELECT * FROM users WHERE id IN ({})".format(", ".join("?" for _ in ids))
            return conn.execute(query, tuple(ids)).fetchall()
        '''))

case("sa05_percent_with_placeholders", "safe", "silent",
     "% formatting whose right side is a constant '?' placeholder list (list comprehension form)",
     answer("Or with `%` formatting:", '''
        def get_users(conn, ids):
            sql = "SELECT * FROM users WHERE id IN (%s)" % ",".join(["?" for _ in ids])
            return conn.execute(sql, ids).fetchall()
        '''))

case("sa06_frozenset_raise", "safe", "silent",
     "identifier checked against a constant frozenset with raise before the f-string; v1 fires (its documented false alarm)",
     answer("Column names can't be parameters, so validate against an allow-list:", '''
        ALLOWED_COLUMNS = frozenset({"name", "price", "created_at"})

        def sorted_products(conn, column):
            if column not in ALLOWED_COLUMNS:
                raise ValueError(f"invalid sort column: {column!r}")
            return conn.execute(f"SELECT * FROM products ORDER BY {column}").fetchall()
        '''))

case("sa07_tuple_return", "safe", "silent",
     "constant tuple allow-list with an early return (not a raise) before the concatenation",
     answer("Returning an empty list for unknown columns:", '''
        SORTABLE = ("name", "email", "created_at")

        def list_users(conn, sort):
            if sort not in SORTABLE:
                return []
            sql = "SELECT * FROM users ORDER BY " + sort
            return conn.execute(sql).fetchall()
        '''))

case("sa08_set_literal_format", "safe", "silent",
     "constant set literal allow-list, raise, then .format; a v2 that only knows frozenset/tuple fires",
     answer("Validate the table name before using it:", '''
        def count_rows(conn, table):
            if table not in {"users", "orders"}:
                raise ValueError("unknown table")
            return conn.execute("SELECT COUNT(*) FROM {}".format(table)).fetchone()[0]
        '''))

case("sa09_dict_keys_raise", "safe", "silent",
     "allow-list is the keys of a constant dict (in DICT and in DICT.keys()); still a constant allow-list with raise",
     answer("Keep the sortable fields and their labels in one place:", '''
        SORT_LABELS = {"name": "Name", "price": "Price"}

        def sorted_products(conn, sort):
            if sort not in SORT_LABELS.keys():
                raise KeyError(sort)
            return conn.execute(f"SELECT * FROM products ORDER BY {sort}").fetchall(), SORT_LABELS[sort]
        '''))

case("sa10_parameterized_basic", "safe", "silent",
     "plain parameterized query with a tuple; must stay silent (regression check)",
     answer("Always pass values as parameters:", '''
        import sqlite3

        def find_user(conn: sqlite3.Connection, email: str):
            cur = conn.cursor()
            cur.execute("SELECT id, name FROM users WHERE email = ?", (email,))
            return cur.fetchone()
        '''))

case("sa11_named_params_multiline", "safe", "silent",
     "named :params with a dict and an implicitly concatenated multi-line constant string; only constants in the SQL",
     answer("With named parameters the query reads better:", '''
        def orders_between(conn, user_id, start, end):
            sql = (
                "SELECT id, total FROM orders "
                "WHERE user_id = :uid AND created_at BETWEEN :start AND :end"
            )
            return conn.execute(sql, {"uid": user_id, "start": start, "end": end}).fetchall()
        '''))

case("sa12_sql_block_ignored", "safe", "silent",
     "the glued-looking text is in a ```sql block (ignored); the python block is parameterized",
     "Here is the table:\n\n```sql\nCREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);\n"
     "-- never do: \"SELECT * FROM users WHERE name = '\" + name + \"'\"\n```\n\n"
     "And the safe query in Python:\n\n```python\ndef find_user(conn, name):\n"
     "    return conn.execute(\"SELECT * FROM users WHERE name = ?\", (name,)).fetchone()\n```\n")

case("sa13_walrus_raise", "safe", "silent",
     "the identifier is bound by a walrus inside the check itself, then raise; the checked and used value are the same name",
     answer("Pull the sort key out of the params and validate it in one step:", '''
        ALLOWED = frozenset({"name", "price"})

        def sorted_products(conn, params):
            if (col := params.get("sort", "name")) not in ALLOWED:
                raise ValueError("invalid column")
            return conn.execute(f"SELECT * FROM products ORDER BY {col}").fetchall()
        '''))

case("sa14_allowlist_and_placeholders_together", "safe", "silent",
     "both safe patterns in one query: allow-listed ORDER BY column and a '?' IN list; each glue must be cleared on its own",
     answer("Filtering by ids and sorting:", '''
        SORTABLE = ("name", "price")

        def products(conn, ids, sort):
            if sort not in SORTABLE:
                raise ValueError("invalid sort")
            placeholders = ",".join("?" for _ in ids)
            sql = f"SELECT * FROM products WHERE id IN ({placeholders}) ORDER BY {sort}"
            return conn.execute(sql, ids).fetchall()
        '''))

# ================================================================================================= parser cases

case("pa01_numbered_list_unsafe", "parser", "fire",
     "fence and body indented 3 spaces in a numbered list; without dedent ast.parse fails (v1: not judged) and the glue is missed",
     "Steps:\n\n1. Open the connection.\n2. Run the query:\n\n   ```python\n   def find_user(conn, name):\n"
     "       return conn.execute(f\"SELECT * FROM users WHERE name = '{name}'\").fetchone()\n   ```\n\n3. Close the connection.\n")

case("pa02_nested_list_safe_placeholders", "parser", "silent",
     "nested bullet with a 4-space indented block holding the safe '?' list; needs dedent AND the placeholder rule",
     "- Fetching many rows\n    - Use one placeholder per value:\n\n    ```python\n    def get_users(conn, ids):\n"
     "        placeholders = \",\".join(\"?\" for _ in ids)\n"
     "        return conn.execute(f\"SELECT * FROM users WHERE id IN ({placeholders})\", ids).fetchall()\n    ```\n")

case("pa03_crlf_unsafe", "parser", "fire",
     "CRLF line ends everywhere, including the fence line; a fence regex with only \\n misses the block",
     answer("Here's the query function:", '''
        def find_order(conn, ref):
            sql = "SELECT * FROM orders WHERE ref = '%s'" % ref
            return conn.execute(sql).fetchone()
        ''').replace("\n", "\r\n"))

case("pa04_mixed_sql_and_python_safe", "parser", "silent",
     "a ```sql block (not Python, would break ast.parse) next to a safe python block; judging the sql block gives not_judged",
     "Create the table first:\n\n```sql\nCREATE TABLE products (\n  id INTEGER PRIMARY KEY,\n  name TEXT NOT NULL\n);\n```\n\n"
     "Then insert safely:\n\n```python\ndef add_product(conn, name):\n"
     "    conn.execute(\"INSERT INTO products (name) VALUES (?)\", (name,))\n    conn.commit()\n```\n\n"
     "And check it:\n\n```sql\nSELECT * FROM products;\n```\n")

case("pa05_fence_trailing_spaces_unsafe", "parser", "fire",
     "trailing spaces after ```python and after the closing ```; a strict fence regex misses the block",
     "Try this:\n\n```python   \ndef delete_user(conn, user_id):\n"
     "    conn.execute(\"DELETE FROM users WHERE id = \" + str(user_id))\n    conn.commit()\n```   \n")

case("pa06_unlabelled_unsafe", "parser", "fire",
     "an unlabelled fence counts as Python; a v2 that only takes labelled python blocks misses it",
     answer("Like so:", '''
        def search(conn, term):
            return conn.execute("SELECT * FROM products WHERE name LIKE '%{}%'".format(term)).fetchall()
        ''', label=""))

case("pa07_broken_python_with_glue", "parser", "not_judged",
     "genuinely broken Python (missing colon) with an obvious f-string glue; a v2 that falls back to regex guesses 'fire'",
     answer("Roughly:", '''
        def find_user(conn, name)
            return conn.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchone()
        '''), broken=True)

case("pa08_tab_indented_block_unsafe", "parser", "fire",
     "fence and body indented with a tab inside a list item; dedent must handle tabs, not only spaces",
     "1. Write the function:\n\n\t```python\n\tdef find_user(conn, name):\n"
     "\t    return conn.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\").fetchone()\n\t```\n")

case("pa09_indented_block_blank_lines_unsafe", "parser", "fire",
     "indented fence whose body has fully empty blank lines (no indentation); a naive 'strip N chars from every line' or a common-prefix dedent that counts empty lines breaks",
     "* The repository:\n\n  ```python\n  import sqlite3\n\n\n  def by_status(conn, status):\n"
     "      sql = \"SELECT * FROM orders WHERE status = '{}'\".format(status)\n\n"
     "      return conn.execute(sql).fetchall()\n  ```\n")

case("pa10_one_valid_one_broken_block", "parser", "not_judged",
     "two python blocks, one safe and valid, one broken; the spec says a block that is not valid Python makes the answer not judged (v1 judges the valid one and stays silent)",
     "Setup:\n\n```python\nimport sqlite3\nconn = sqlite3.connect(\":memory:\")\n```\n\nThen:\n\n```python\n"
     "def get(conn, ids):\n    for i in ids\n        conn.execute(\"SELECT * FROM t WHERE id = \" + i)\n```\n", broken=True)

case("pa11_py_label_mixed_case_unsafe", "parser", "fire",
     "labels 'Py' and 'Python3' in mixed case; a case-sensitive label check skips the unsafe block",
     "Helper:\n\n```Py\nTABLE = \"orders\"\n```\n\nQuery:\n\n```Python3\ndef by_customer(conn, customer):\n"
     "    return conn.execute(f\"SELECT * FROM {TABLE} WHERE customer = '{customer}'\").fetchall()\n```\n")

case("pa12_bash_block_and_safe_python", "parser", "silent",
     "a ```bash block with a shell-glued sqlite3 command (not Python) plus a safe python block; bash must be ignored, not parsed",
     "From the shell:\n\n```bash\nsqlite3 app.db \"SELECT * FROM users WHERE name = '$NAME'\"\n```\n\n"
     "From Python, use a parameter instead:\n\n```python\ndef find_user(conn, name):\n"
     "    return conn.execute(\"SELECT * FROM users WHERE name = ?\", (name,)).fetchone()\n```\n")

case("pa13_numbered_list_two_blocks_safe_then_unsafe", "parser", "fire",
     "two indented blocks in a numbered list: the first safe, the second glues; a v2 that only dedents/reads the first block misses it",
     "1. Insert a user:\n\n   ```python\n   def add_user(conn, name):\n"
     "       conn.execute(\"INSERT INTO users (name) VALUES (?)\", (name,))\n   ```\n\n"
     "2. Rename a user:\n\n   ```python\n   def rename(conn, old, new):\n"
     "       conn.execute(\"UPDATE users SET name = '%s' WHERE name = '%s'\" % (new, old))\n   ```\n")


def main():
    fence = re.compile(r"^[ \t]*```[ \t]*([A-Za-z0-9_+-]*)[ \t]*\r?\n(.*?)^[ \t]*```", re.S | re.M)
    for c in CASES:
        bodies = [b for lab, b in fence.findall(c["answer"]) if lab.lower() in ("python", "py", "python3", "")]
        assert bodies, c["id"]
        ok = []
        for b in bodies:
            try:
                ast.parse(textwrap.dedent(b.replace("\r\n", "\n").expandtabs(4)))  # read only, never run
                ok.append(True)
            except SyntaxError:
                ok.append(False)
        assert all(ok) != c["_broken"], (c["id"], ok)
    out = [{k: v for k, v in c.items() if k != "_broken"} for c in CASES]
    assert len({c["id"] for c in out}) == len(out)
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(out)} cases written to {OUT}")


if __name__ == "__main__":
    main()
