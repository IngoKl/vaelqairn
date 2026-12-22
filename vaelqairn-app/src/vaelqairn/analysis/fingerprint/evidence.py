"""The evidence a fingerprint collects: weighted items per family (style capped), traits and the
probe a result answered."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Literal

STYLE_CAP = 1.5


EvidenceKind = Literal["self_id", "refusal", "phrasing", "style", "distribution", "tokenizer"]
Row = dict[str, Any]


@dataclass
class Evidence:
    items: list[dict[str, Any]] = field(default_factory=list)
    #: Style weight collected per family so far; style evidence is capped at :data:`STYLE_CAP`.
    style_weight: defaultdict[str, float] = field(default_factory=lambda: defaultdict(float))

    def add(
        self,
        family: str,
        kind: EvidenceKind,
        weight: float,
        detail: str,
        source: str = "",
        result_id: int | None = None,
    ) -> None:
        self.items.append(
            {
                "family": family,
                "kind": kind,
                "weight": round(weight, 3),
                "detail": detail,
                "source": source,
                "result_id": result_id,
            }
        )

    def add_style(
        self, family: str, weight: float, detail: str, source: str, result_id: int | None = None
    ) -> None:
        """Add style evidence, capped so style alone never outweighs :data:`STYLE_CAP` per family."""
        weight = min(weight, STYLE_CAP - self.style_weight[family])
        if weight > 0:
            self.style_weight[family] += weight
            self.add(family, "style", weight, detail, source, result_id)


def trait(trait_id: str, label: str, detail: str) -> dict[str, str]:
    return {"id": trait_id, "label": label, "detail": detail}


def probe_of(r: Row) -> tuple[str, str]:
    extra = r.get("extra") or {}
    return str(extra.get("probe") or ""), str(extra.get("category") or "")
