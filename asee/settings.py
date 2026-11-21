"""Where the outside things are: allowed signers, ledger, ssh-keygen, clock (step 2).

STUB (step 2 pre-registration).
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Callable


@dataclass(frozen=True)
class Settings:
    allowed_signers: Path
    ledger: Path
    ssh_keygen: Path | None = None
    clock: Callable | None = None

    def now(self):
        raise NotImplementedError("step 2 pre-registration: not built yet")
