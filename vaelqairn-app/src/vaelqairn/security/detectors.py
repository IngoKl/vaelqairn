"""Secret and credential detectors — re-exported from :mod:`vaelqairn.analysis.detectors`.

The detectors now live in the ``analysis`` layer so the analysis scorers (``analysis.scorers``) can
reuse them without ``analysis`` importing ``security`` (which would make the two packages a cycle).
This module keeps the historical import path (``from vaelqairn.security.detectors import …``) working
for the per-response scan (``vaelqairn.detection``) and the content-reading modules.
"""

from __future__ import annotations

from vaelqairn.analysis.detectors import (
    DETECTOR_IDS,
    DETECTORS,
    LABELS,
    Detector,
    SecretMatch,
    entropy,
    find_secrets,
    line_around,
    mask,
)

__all__ = [
    "DETECTORS",
    "DETECTOR_IDS",
    "LABELS",
    "Detector",
    "SecretMatch",
    "entropy",
    "find_secrets",
    "line_around",
    "mask",
]
