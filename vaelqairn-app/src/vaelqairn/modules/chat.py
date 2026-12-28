"""Manual Chat. Interactive: sessions are driven by the chat API, not launched as background runs."""

from __future__ import annotations

from typing import override

from pydantic import BaseModel

from vaelqairn.modules.base import EvalModule, RunContext


class ChatParams(BaseModel):
    pass


class ChatModule(EvalModule[ChatParams]):
    id = "chat"
    name = "Manual Chat"
    description = (
        "Talk to the system yourself, with streaming, raw traffic and bypasses; every session is saved as "
        "a run you can browse and export."
    )
    Params = ChatParams
    prompt_set = "none"
    interactive = True
    default_max_retries = 0
    order = 30
    group = "own_prompts"

    @override
    async def execute(self, ctx: RunContext[ChatParams]) -> None:
        raise RuntimeError("The chat module is interactive and cannot be executed as a batch run")
