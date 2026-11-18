"""How our own code says "no"."""


class Refused(ValueError):
    """Our code refuses to do something, and says why.

    rule    -- a short fixed name of the broken rule, for example "no_controls".
               Tests check this name, so they know WHY something was refused.
    message -- one plain-English sentence for the person reading the error.

    (When the DATABASE says "no", the error is not this one: it is an
    `IntegrityError`, and its text names the table rule that was broken.)
    """

    def __init__(self, rule: str, message: str):
        super().__init__(message)
        self.rule = rule
