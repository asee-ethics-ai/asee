"""Step 6: tests added during the build, for break-it rows that stayed green (each seen to fail on its break first:
prereg/step6_added_tests_failing_output.txt, made by prereg/seen_to_fail_step6.py).
"""

from asee.signing import sign_fingerprint, signature_in_one_form
from helpers import SSH_KEYGEN


def test_added_s6_a_signature_whose_last_line_end_was_replaced_is_not_in_its_one_form(throw_away_keys):
    # Break R5-sig_trailing (only "the end line is somewhere in the text" checked): the armour's last line end replaced
    # by a carriage return keeps the end line in the text and the same base64 body, so only the exact ending sees it.
    signature = sign_fingerprint("0" * 64, key_path=throw_away_keys.signer_key, ssh_keygen=SSH_KEYGEN)

    assert signature_in_one_form(signature[:-1] + "\r") is False
    assert signature_in_one_form(signature) is True
