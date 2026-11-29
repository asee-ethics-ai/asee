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

ROW_SEAL_FORMAT = "asee-record-row-v1"
ROW_SEALED_RECORD_FIELDS = ("id", "signature", "signature_tool")
ROW_SEALED_LINK_FIELDS = ("id", "position", "control_id")
ROW_SEALED_CONTROL_FIELDS = ("created_at",)


def row_seal(connection, hypothesis_id):
    """The row seal of the record as stored now (None if there is no such record)."""
    raise NotImplementedError("step 6: row_seal")
