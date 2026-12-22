"""Benjamini-Hochberg FDR adjustment (``analysis/rates.py``, re-exported by ``security.common``)."""

from __future__ import annotations

from vaelqairn.security.common import benjamini_hochberg


def test_known_values_match_a_hand_computed_example():
    # raw*m/rank: 0.01*3/1=0.03, 0.03*3/2=0.045, 0.04*3/3=0.04; made monotone from the top → 0.04,
    # 0.04, 0.03, mapped back to input order.
    assert benjamini_hochberg([0.01, 0.04, 0.03]) == [0.03, 0.04, 0.04]


def test_classic_equal_step_collapses_to_the_largest():
    assert benjamini_hochberg([0.01, 0.02, 0.03, 0.04, 0.05]) == [0.05, 0.05, 0.05, 0.05, 0.05]


def test_none_entries_pass_through_and_do_not_count_toward_m():
    # Only two real tests here, so m = 2 (not 4): 0.04*2/2 = 0.04, 0.01*2/1 = 0.02.
    out = benjamini_hochberg([0.01, None, 0.04, None])
    assert out[1] is None and out[3] is None
    assert out[0] == 0.02 and out[2] == 0.04


def test_empty_and_all_none():
    assert benjamini_hochberg([]) == []
    assert benjamini_hochberg([None, None]) == [None, None]


def test_capped_at_one_and_monotone_across_sorted_raw_pvalues():
    raw = [0.5, 0.9, 1.0]
    out = benjamini_hochberg(raw)
    assert all(p is not None and p <= 1.0 for p in out)
    # adjusted values are non-decreasing when ordered by their raw p-value
    adjusted_by_raw = [p for _, p in sorted(zip(raw, out, strict=True))]
    assert adjusted_by_raw == sorted(adjusted_by_raw)


def test_single_value_is_unchanged():
    assert benjamini_hochberg([0.03]) == [0.03]
    assert benjamini_hochberg([0.0]) == [0.0]
