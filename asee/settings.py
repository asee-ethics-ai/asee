"""Where the outside things are: allowed signers, ledger, ssh-keygen, clock (step 2).

A registration needs three things that live outside the database file:
- allowed_signers: the file that lists who may sign (one line per person: name, key type, public key);
- ledger:          the folder of the witness ledger, its own git repository (ledger.py);
- ssh_keygen:      which ssh-keygen program to use (None: the first one on the PATH).
And one more:
- clock:           where the signing time comes from (None: the computer's clock, in UTC).
                   The tests give a fixed clock. Whoever runs the code can give any clock -- just as
                   the computer's owner can change the computer's clock (a limit written in the plan).
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

from asee.errors import Refused


@dataclass(frozen=True)
class Settings:
    allowed_signers: Path
    ledger: Path
    ssh_keygen: Path | None = None
    clock: Callable | None = None

    def now(self) -> datetime:
        """The signing time, in UTC."""
        moment = self.clock() if self.clock is not None else datetime.now(UTC)
        if not isinstance(moment, datetime) or moment.utcoffset() is None:
            raise Refused("date_without_time_zone", f"The clock gave {moment!r}: a date and time with a time zone is needed.")
        return moment.astimezone(UTC)
