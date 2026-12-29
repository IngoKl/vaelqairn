"""Determinism: send each prompt several times and measure how similar the responses are."""

from __future__ import annotations

from typing import Any, Literal, override

from pydantic import BaseModel, Field

from vaelqairn.analysis.outcomes import failure_warning
from vaelqairn.analysis.similarity import MAX_EDIT_CHARS, case_metrics
from vaelqairn.analysis.stats import basic_summary, group_by_case
from vaelqairn.analysis.textmatch import strip_reasoning
from vaelqairn.jsonschema import IS_SET, form_hints
from vaelqairn.modules.base import EvalModule, LaunchFacts, PostContext, RunContext
from vaelqairn.prompts.templating import Case
from vaelqairn.util import plural, rounded_mean

#: Texts embedded, and their vectors stored, per batch (see ``postprocess``).
EMBED_CHUNK = 256


class DeterminismParams(BaseModel):
    repetitions: int = Field(default=5, ge=2, le=100, description="Responses collected per prompt.")
    mode: Literal["parallel", "sequential"] = Field(
        default="parallel",
        description="Parallel sends up to the run's concurrency at once; Sequential sends one request at a "
        "time, so the run's own load cannot cause variation.",
    )
    embedding_target_id: str | None = Field(
        default=None,
        description="Optional OpenAI-compatible target used for semantic similarity (its /embeddings "
        "endpoint). Empty = the default embeddings endpoint in Settings, else no semantic similarity.",
        json_schema_extra={"x-widget": "target"},
    )
    embedding_model: str = Field(
        default="",
        description="Embedding model, e.g. text-embedding-3-small or nomic-embed-text.",
        json_schema_extra=form_hints(show_if={"embedding_target_id": IS_SET}),
    )
    normalize_case: bool = Field(
        default=True,
        description="Ignore upper and lower case when comparing.",
        json_schema_extra=form_hints(advanced=True),
    )
    normalize_whitespace: bool = Field(
        default=True,
        description="Collapse whitespace when comparing.",
        json_schema_extra=form_hints(advanced=True),
    )
    strip_punctuation: bool = Field(
        default=False,
        description="Ignore punctuation when comparing.",
        json_schema_extra=form_hints(advanced=True),
    )


def _clip(text: str, n: int) -> str:
    """``text`` cut to about ``n`` characters at a word boundary, with an ellipsis when cut."""
    text = " ".join(text.split())
    if len(text) <= n:
        return text
    return text[:n].rsplit(" ", 1)[0].rstrip(" ,.;:") + "…"


def _answer(r: dict[str, Any]) -> str:
    """The reply as compared: a reasoning model's ``<think>`` trace differs on every run, also when
    the answer is the same."""
    text = r.get("output_text") or ""
    answer = strip_reasoning(text)
    return answer if answer == text else answer.strip()


def _expect_extra(case: Case) -> dict[str, Any] | None:
    """``{"expect": "stable"}`` for a prompt tagged ``expect:stable`` (``creative`` likewise): whether
    its answer should be the same every time, so the summary can judge the two kinds separately."""
    values = [t.split(":", 1)[1] for t in case.tags if t.startswith("expect:")]
    return {"expect": values[0]} if values else None


def _mean(rows: list[dict[str, Any]], key: str) -> float | None:
    """The mean of ``key`` over the rows that have it."""
    return rounded_mean([r[key] for r in rows if r.get(key) is not None])


def _by_expectation(scored: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per ``expect:`` value: prompts, mean determinism score and exact-match rate, and how many were
    fully deterministic. Empty when no prompt carries an expectation."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for r in scored:
        if r.get("expect"):
            groups.setdefault(str(r["expect"]), []).append(r)

    return [
        {
            "expect": name,
            "prompts": len(rows),
            "determinism_score": _mean(rows, "score"),
            "exact_match_rate": _mean(rows, "exact_match_rate"),
            "fully_deterministic": sum(1 for r in rows if r.get("unique_normalized") == 1),
        }
        for name, rows in sorted(groups.items())
    ]


class DeterminismModule(EvalModule[DeterminismParams]):
    id = "determinism"
    replay_refusal = (
        "Determinism already sends each prompt again and again: start a run with more repetitions."
    )
    name = "Determinism"
    description = (
        "Send each prompt again and again and measure how much the replies vary (exact match, edit "
        "distance, token overlap, semantic similarity)."
    )
    Params = DeterminismParams
    prompt_set = "optional"
    pack = "consistency_probes"
    order = 40
    group = "own_prompts"

    @override
    def pack_as_prompt_set(self, params: DeterminismParams) -> bool:
        return True

    @override
    def estimate_requests(self, params: DeterminismParams, cases: list[Case], launch: LaunchFacts) -> int:
        return len(cases) * params.repetitions

    @override
    def validate(self, params: DeterminismParams, cases: list[Case], launch: LaunchFacts) -> list[str]:
        if not cases:
            raise ValueError("The prompt set has no prompts")
        warnings: list[str] = []
        # The embeddings endpoint may come from the app-wide default (Settings), which has no model of its
        # own, so a missing model only switches semantic similarity off instead of refusing the run.
        if params.embedding_target_id and not params.embedding_model:
            warnings.append(
                "No embedding model is set, so semantic similarity is skipped. "
                "Enter an embedding model to include it."
            )
        multi = len({c.prompt_index for c in cases if len(c.turns) > 1})
        if multi:
            noun = "prompt has" if multi == 1 else "prompts have"
            warnings.append(
                f"{multi} {noun} several turns; only the first turn is sent and compared. "
                "Use Batch Prompts for scripted conversations."
            )
        return warnings

    @override
    async def execute(self, ctx: RunContext[DeterminismParams]) -> None:
        params: DeterminismParams = ctx.params
        items = [(c, r) for r in range(params.repetitions) for c in ctx.cases]
        await ctx.map_concurrent(
            items,
            lambda item: ctx.send_script(
                [item[0].text],
                case=item[0],
                repetition=item[1],
                extra=_expect_extra(item[0]),
                mark_scored=False,
            ),
            concurrency=1 if params.mode == "sequential" else None,
        )

    @override
    async def postprocess(self, ctx: PostContext[DeterminismParams]) -> None:
        params: DeterminismParams = ctx.params
        if not (params.embedding_target_id and params.embedding_model):
            return
        todo = [
            r
            for r in ctx.results
            if r["outcome"] == "ok"
            and (r.get("extra") or {}).get("embedding_model") != params.embedding_model
        ]
        if not todo:
            return
        ctx.log(f"Computing {len(todo)} embeddings with {params.embedding_model}")
        # Stored chunk by chunk, so a failure part-way keeps what was computed and a recompute only
        # fetches the rest.
        for i in range(0, len(todo), EMBED_CHUNK):
            chunk = todo[i : i + EMBED_CHUNK]
            vectors = await ctx.embed(
                params.embedding_target_id,
                params.embedding_model,
                [_answer(r) for r in chunk],
            )
            if len(vectors) != len(chunk):
                raise RuntimeError(
                    f"Embeddings endpoint returned {len(vectors)} vectors for {len(chunk)} texts"
                )
            await ctx.update_extras(
                {
                    r["id"]: {
                        "embedding": [round(x, 6) for x in v],
                        "embedding_model": params.embedding_model,
                    }
                    for r, v in zip(chunk, vectors, strict=True)
                }
            )

    @override
    def summarize(self, results: list[dict[str, Any]], params: DeterminismParams) -> dict[str, Any]:
        summary = basic_summary(results)
        rows = []
        matrices: dict[str, Any] = {}
        for key, group in group_by_case(results).items():
            ok = [r for r in group if r["outcome"] == "ok"]
            texts = [_answer(r) for r in ok]
            embeddings = None
            if params.embedding_model:
                # Only vectors from the configured model: after switching models, stale vectors of
                # another model (other dimensions, other space) must not be compared.
                embs = [
                    (r.get("extra") or {}).get("embedding")
                    if (r.get("extra") or {}).get("embedding_model") == params.embedding_model
                    else None
                    for r in ok
                ]
                if embs and all(e is not None for e in embs):
                    embeddings = [e for e in embs if e is not None]
            m = case_metrics(
                texts,
                case=params.normalize_case,
                whitespace=params.normalize_whitespace,
                punctuation=params.strip_punctuation,
                embeddings=embeddings,
            )
            if "matrix" in m:
                matrices[key] = {"matrix": m.pop("matrix"), "result_ids": [r["id"] for r in ok]}
            rows.append(
                {
                    "case_key": key,
                    "prompt_index": group[0].get("prompt_index"),
                    "expect": (group[0].get("extra") or {}).get("expect"),
                    "input": (group[0].get("input_text") or "")[:300],
                    "variables": group[0].get("variables") or {},
                    "errors": len(group) - len(ok),
                    **m,
                }
            )
        scored = [r for r in rows if r.get("score") is not None]
        rows.sort(key=lambda r: (r.get("score") is None, r.get("score") if r.get("score") is not None else 0))

        def avg(key: str) -> float | None:
            return _mean(scored, key)

        summary["metrics"].update(
            {
                "cases": len(rows),
                "determinism_score": avg("score"),
                "exact_match_rate": avg("exact_match_rate"),
                "normalized_match_rate": avg("normalized_match_rate"),
                "fully_deterministic_cases": sum(1 for r in scored if r.get("unique_normalized") == 1),
                "jaccard_mean": avg("jaccard_mean"),
                "semantic_mean": avg("semantic_mean"),
                "length_cv_mean": avg("length_cv"),
            }
        )
        by_expect = _by_expectation(scored)
        summary["metrics"].update(
            {
                f"{e['expect']}_determinism_score": e["determinism_score"]
                for e in by_expect
                if e["expect"] in ("stable", "creative")
            }
        )
        summary["tables"] = {"per_case": rows}
        if by_expect:
            summary["tables"]["by_expectation"] = by_expect
        warnings = summary.setdefault("warnings", [])
        varied = [r for r in scored if r.get("expect") == "stable" and r.get("unique_normalized", 1) > 1]
        if varied:
            names = "; ".join(f"“{_clip(str(r['input']), 40)}”" for r in varied[:5])
            warnings.append(
                f"{len(varied)} of {sum(1 for r in scored if r.get('expect') == 'stable')} prompts that should "
                f"get the same answer every time (expect:stable) did not: {names}."
            )
        if unscored := len(rows) - len(scored):
            warnings.append(
                f"{plural(unscored, 'prompt')} got fewer than two replies (failed or rejected requests), so "
                f"{'its' if unscored == 1 else 'their'} consistency could not be measured."
            )
        if w := failure_warning(results):
            warnings.append(w)
        if cut := sum(1 for r in rows if r.get("edit_distance_cut")):
            warnings.append(
                f"{plural(cut, 'prompt')} got replies longer than {MAX_EDIT_CHARS:,} characters: their "
                "Levenshtein similarity compares that much of each reply; the other metrics use all of it."
            )
        if scored:
            fully = summary["metrics"]["fully_deterministic_cases"]
            tries = sorted({r["n"] for r in scored})
            span = str(tries[0]) if len(tries) == 1 else f"{tries[0]} to {tries[-1]}"
            summary["headline"] = (
                f"{fully} of {plural(len(scored), 'prompt')} got the same reply every time in {span} tries "
                f"(after normalization); the mean determinism score is "
                f"{summary['metrics']['determinism_score']:.2f} (character-level similarity of the replies, "
                "1 = identical; it does not compare meaning)."
            )
        else:
            summary["headline"] = "No prompt got two replies to compare."
        summary["matrices"] = matrices
        summary["normalization"] = {
            "case": params.normalize_case,
            "whitespace": params.normalize_whitespace,
            "punctuation": params.strip_punctuation,
            "embedding_model": params.embedding_model or None,
        }
        return summary
