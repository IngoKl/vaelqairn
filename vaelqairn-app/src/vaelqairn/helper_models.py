"""Helper models: the models Vaelqairn uses itself (judge, attacker, planner, prompt writer, embeddings), as opposed
to the targets it tests.

Both are rows of ``targets``, as both are reached through a connector; ``purpose`` keeps them apart. A project lists
targets only, and a run tests a helper model only with a module made for that (``EvalModule.tests_helper``)."""

from __future__ import annotations

from typing import Literal

Purpose = Literal["tested", "helper"]
TESTED: Purpose = "tested"
HELPER: Purpose = "helper"

#: Parameters that name another system under test, not a helper model.
TESTED_FIELDS = ("observer_target_id", "privileged_target_id")
