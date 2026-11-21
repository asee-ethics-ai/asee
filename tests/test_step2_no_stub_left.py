"""Step 2 -- no stub is left once the build is done.

The pre-registration commit holds stubs (functions that raise NotImplementedError). The test
helper `register` falls back to step 1's unsigned registration ONLY while such a stub exists.
This test fails while any stub is left, so the fallback cannot hide anything after the build.
"""

from pathlib import Path

import asee


def test_step2_no_stub_left_in_the_asee_package():
    package = Path(asee.__file__).parent
    stubs = [
        f"{path.name}:{number}"
        for path in sorted(package.glob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if "NotImplementedError" in line
    ]

    assert stubs == []
