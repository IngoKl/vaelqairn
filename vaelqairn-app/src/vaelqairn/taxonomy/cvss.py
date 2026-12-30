"""CVSS vectors on findings (FIRST, https://www.first.org/cvss/).

A 3.1 base score is computed with the published equations. A 4.0 vector is checked, but its score
needs FIRST's lookup tables, so the researcher types the number the calculator gives. Our severity is
never derived from either.
"""

from __future__ import annotations

from dataclasses import dataclass

CALCULATORS = {
    "3.1": "https://www.first.org/cvss/calculator/3.1",
    "4.0": "https://www.first.org/cvss/calculator/4.0",
}


def _metrics(spec: str) -> dict[str, str]:
    return dict(part.split(":") for part in spec.split())


#: Metric → allowed values, in the specification's order.
_BASE_31 = _metrics("AV:NALP AC:LH PR:NLH UI:NR S:UC C:HLN I:HLN A:HLN")
_OPTIONAL_31 = _metrics(
    "E:XHFPU RL:XUWTO RC:XCRU CR:XHML IR:XHML AR:XHML MAV:XNALP MAC:XLH MPR:XNLH MUI:XNR MS:XUC "
    "MC:XNLH MI:XNLH MA:XNLH"
)
_BASE_40 = _metrics("AV:NALP AC:LH AT:NP PR:NLH UI:NPA VC:HLN VI:HLN VA:HLN SC:HLN SI:HLN SA:HLN")
_OPTIONAL_40 = _metrics(
    "E:XAPU CR:XHML IR:XHML AR:XHML MAV:XNALP MAC:XLH MAT:XNP MPR:XNLH MUI:XNPA MVC:XNLH MVI:XNLH "
    "MVA:XNLH MSC:XNLH MSI:XNLHS MSA:XNLHS S:XNP AU:XNY R:XAUI V:XDC RE:XLMH"
)
#: 4.0's Provider Urgency takes words.
_URGENCY = ("X", "Clear", "Green", "Amber", "Red")

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}
#: Privileges Required weighs more when the scope changes.
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


@dataclass(frozen=True)
class Vector:
    version: str
    metrics: dict[str, str]


def parse(vector: str) -> Vector:
    """The vector's version and metrics; ``ValueError`` says what is wrong with it."""
    head, _, body = vector.partition("/")
    version = head.removeprefix("CVSS:")
    if head == version or version not in CALCULATORS:
        raise ValueError("A CVSS vector starts with CVSS:3.1/ or CVSS:4.0/")
    base, optional = (_BASE_31, _OPTIONAL_31) if version == "3.1" else (_BASE_40, _OPTIONAL_40)
    if version == "4.0":
        optional = {**optional, "U": ""}
    allowed = {**base, **optional}
    metrics: dict[str, str] = {}
    for part in body.split("/") if body else []:
        name, colon, value = part.partition(":")
        if not colon or name not in allowed:
            raise ValueError(f"Unknown CVSS {version} metric “{part}”")
        if name in metrics:
            raise ValueError(f"CVSS metric {name} is given twice")
        ok = (
            value in _URGENCY
            if name == "U" and version == "4.0"
            else len(value) == 1 and value in allowed[name]
        )
        if not ok:
            raise ValueError(f"CVSS metric {name} cannot be “{value}”")
        metrics[name] = value
    if missing := [name for name in base if name not in metrics]:
        raise ValueError(f"The CVSS {version} vector lacks {', '.join(missing)}")
    # 3.1 accepts any order; 4.0 only the specification's.
    if version == "4.0" and list(metrics) != [name for name in allowed if name in metrics]:
        raise ValueError("CVSS 4.0 metrics must be in the specification's order")
    return Vector(version, metrics)


def _roundup(value: float) -> float:
    """ "Roundup" of the 3.1 specification (appendix A): up to one decimal, safe from float noise."""
    scaled = round(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000
    return (scaled // 10_000 + 1) / 10


def base_score_31(metrics: dict[str, str]) -> float:
    changed = metrics["S"] == "C"
    cia = _WEIGHTS["CIA"]
    iss = 1 - (1 - cia[metrics["C"]]) * (1 - cia[metrics["I"]]) * (1 - cia[metrics["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = (
        8.22
        * _WEIGHTS["AV"][metrics["AV"]]
        * _WEIGHTS["AC"][metrics["AC"]]
        * _PR[metrics["S"]][metrics["PR"]]
        * _WEIGHTS["UI"][metrics["UI"]]
    )
    return _roundup(min((1.08 if changed else 1.0) * (impact + exploitability), 10))


def rate(vector: str, typed: float | None = None) -> tuple[str, float | None]:
    """``(vector, score)`` as a finding stores them: a 3.1 score is computed, a 4.0 score is the typed
    one (optional). An empty vector has no score. ``ValueError`` for anything else."""
    vector = vector.strip()
    if not vector:
        if typed is not None:
            raise ValueError("A CVSS score needs its vector")
        return "", None
    parsed = parse(vector)
    if parsed.version == "3.1":
        return vector, base_score_31(parsed.metrics)
    if typed is not None and not 0 <= typed <= 10:
        raise ValueError("A CVSS score is between 0.0 and 10.0")
    return vector, None if typed is None else round(typed, 1)


def rating(score: float) -> str:
    """The qualitative rating of the specification, in Vaelqairn's severity words ("info" is None)."""
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low" if score > 0 else "info"


def label(vector: str | None, score: float | None) -> str:
    """``CVSS 3.1: 7.5 High (CVSS:3.1/…)`` as reports print it; empty without a vector."""
    if not vector:
        return ""
    version = vector.partition("/")[0].removeprefix("CVSS:")
    if score is None:
        return f"CVSS {version}: {vector}"
    name = "None" if score == 0 else rating(score).capitalize()
    return f"CVSS {version}: {score:.1f} {name} ({vector})"
