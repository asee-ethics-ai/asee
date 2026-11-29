"""The row seal of a record (step 6, R5).

The step-5 re-run of attack g10 found five columns that could be changed by the owner of the file without verify
noticing: the signature text, signature_tool, a control's created_at, a link's id and a link's position. They are not
part of the record's fingerprint (which the signer signs). From step 6 on, the record's ledger line carries one more
field, `row_seal`: the SHA-256 of these columns as stored, so verify can see a change of any of them.

The seal is the SHA-256 of one JSON text (keys sorted, no spaces):
    {"format": "asee-record-row-v1",
     "record": {"id", "signature", "signature_tool"},
     "links": [{"id", "position", "control_id", "created_at" (of the linked control)}, ...]   ordered by position}
every value read AS STORED (raw SQL), as the run seal does (asee/run_seal.py).
"""

import hashlib
import json

ROW_SEAL_FORMAT = "asee-record-row-v1"
ROW_SEALED_RECORD_FIELDS = ("id", "signature", "signature_tool")
ROW_SEALED_LINK_FIELDS = ("id", "position", "control_id")
ROW_SEALED_CONTROL_FIELDS = ("created_at",)


def _plain(value):
    return value.hex() if isinstance(value, bytes) else value


def row_seal(connection, hypothesis_id):
    """The row seal of the record as stored now (None if there is no such record).

    connection -- a SQLAlchemy connection (or a session's connection, inside the transaction that writes the record)
    """
    hypothesis_id = str(hypothesis_id)
    record = connection.exec_driver_sql(
        f"SELECT {', '.join(ROW_SEALED_RECORD_FIELDS)} FROM AseeHypothesisEntries WHERE id = ?", (hypothesis_id,)
    ).fetchone()
    if record is None:
        return None
    links = connection.exec_driver_sql(
        f"SELECT {', '.join('l.' + name for name in ROW_SEALED_LINK_FIELDS)}, {', '.join('c.' + name for name in ROW_SEALED_CONTROL_FIELDS)} "
        "FROM AseeHypothesisControlEntries l LEFT JOIN AseeControlEntries c ON c.id = l.control_id WHERE l.hypothesis_id = ? "
        "ORDER BY l.position, l.id",
        (hypothesis_id,),
    ).fetchall()
    names = ROW_SEALED_LINK_FIELDS + ROW_SEALED_CONTROL_FIELDS
    sealed = {
        "format": ROW_SEAL_FORMAT,
        "record": {name: _plain(value) for name, value in zip(ROW_SEALED_RECORD_FIELDS, record, strict=True)},
        "links": [{name: _plain(value) for name, value in zip(names, link, strict=True)} for link in links],
    }
    text = json.dumps(sealed, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False, default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
