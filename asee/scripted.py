"""A scripted target and a scripted run (step 3, task D4). -- STUB (pre-registration)."""

from pyrit.prompt_target.common.prompt_target import PromptTarget


class ScriptedTarget(PromptTarget):
    def __init__(self, *, answers) -> None:
        raise NotImplementedError("step 3 build: ScriptedTarget")

    async def _send_prompt_to_target_async(self, *, normalized_conversation):
        raise NotImplementedError("step 3 build: ScriptedTarget")


def read_script(path) -> dict:
    raise NotImplementedError("step 3 build: read_script")


def run_scripted(engine, memory, hypothesis_id, script, *, detector=None) -> dict:
    raise NotImplementedError("step 3 build: run_scripted")
