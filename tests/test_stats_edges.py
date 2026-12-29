"""Exact edge-case tests for the statistical accumulators."""

from __future__ import annotations

from typing import List, Tuple

import pytest

from breach_analyzer.stats import LogHistogram, StatsAccumulator, _TopEntry


def _build(
    entries: List[Tuple[str, int]],
    *,
    top_k: int = 10,
    max_distinct_counts: int = 100_000,
    histogram_bins: int = 64,
) -> StatsAccumulator:
    accumulator = StatsAccumulator(
        top_k=top_k,
        max_distinct_counts=max_distinct_counts,
        histogram_bins=histogram_bins,
    )
    for key, count in entries:
        accumulator.add(key, count)
    return accumulator


def _histogram(
    values: List[int], *, max_buckets: int = 64
) -> LogHistogram:
    histogram = LogHistogram(max_buckets=max_buckets)
    for value in values:
        histogram.add(value)
    return histogram


def test_exact_summary_for_four_distinct_counts() -> None:
    accumulator = _build(
        [("k1", 1), ("k2", 2), ("k3", 3), ("k4", 4)], top_k=2
    )
    assert accumulator.summary() == {
        "unique_hashes": 4,
        "total_observations": 10,
        "min_count": 1,
        "max_count": 4,
        "mean_count": 2.5,
        "stddev_count": 1.118034,
        "coefficient_of_variation": 0.447214,
        "histogram": [
            {"lower": 1, "upper": 1, "keys": 1, "label": "1"},
            {"lower": 2, "upper": 2, "keys": 1, "label": "2"},
            {"lower": 3, "upper": 3, "keys": 1, "label": "3"},
            {"lower": 4, "upper": 7, "keys": 1, "label": "4-7"},
        ],
        "distribution_detail": "exact",
        "distinct_count_values": 4,
        "top_k": 2,
        "median_count": 2.0,
        "p90_count": 4.0,
        "p95_count": 4.0,
        "p99_count": 4.0,
        "gini": 0.25,
        "entropy_bits": 1.846439,
        "effective_unique": 3.6,
        "hhi": 3000.0,
        "top_k_share": 0.7,
        "quantile_method": "exact_nearest_rank",
    }
    assert accumulator.top_entries() == [(4, "k4"), (3, "k3")]


def test_exact_summary_for_equal_counts() -> None:
    accumulator = _build(
        [(f"k{index}", 3) for index in range(5)], top_k=2
    )
    assert accumulator.summary() == {
        "unique_hashes": 5,
        "total_observations": 15,
        "min_count": 3,
        "max_count": 3,
        "mean_count": 3.0,
        "stddev_count": 0.0,
        "coefficient_of_variation": 0.0,
        "histogram": [{"lower": 3, "upper": 3, "keys": 5, "label": "3"}],
        "distribution_detail": "exact",
        "distinct_count_values": 1,
        "top_k": 2,
        "median_count": 3.0,
        "p90_count": 3.0,
        "p95_count": 3.0,
        "p99_count": 3.0,
        "gini": 0.0,
        "entropy_bits": 2.321928,
        "effective_unique": 5.0,
        "hhi": 2000.0,
        "top_k_share": 0.4,
        "quantile_method": "exact_nearest_rank",
    }
    assert accumulator.top_entries() == [(3, "k0"), (3, "k1")]


def test_exact_summary_for_single_count() -> None:
    accumulator = _build([("only", 7)])
    assert accumulator.summary() == {
        "unique_hashes": 1,
        "total_observations": 7,
        "min_count": 7,
        "max_count": 7,
        "mean_count": 7.0,
        "stddev_count": 0.0,
        "coefficient_of_variation": 0.0,
        "histogram": [{"lower": 4, "upper": 7, "keys": 1, "label": "4-7"}],
        "distribution_detail": "exact",
        "distinct_count_values": 1,
        "top_k": 10,
        "median_count": 7.0,
        "p90_count": 7.0,
        "p95_count": 7.0,
        "p99_count": 7.0,
        "gini": 0.0,
        "entropy_bits": 0.0,
        "effective_unique": 1.0,
        "hhi": 10000.0,
        "top_k_share": 1.0,
        "quantile_method": "exact_nearest_rank",
    }
    assert accumulator.top_entries() == [(7, "only")]


def test_empty_accumulator_summary() -> None:
    assert StatsAccumulator(top_k=3).summary() == {
        "unique_hashes": 0,
        "total_observations": 0,
        "min_count": None,
        "max_count": None,
        "mean_count": 0.0,
        "stddev_count": 0.0,
        "coefficient_of_variation": None,
        "histogram": [],
        "distribution_detail": "exact",
        "distinct_count_values": 0,
        "top_k": 3,
        "median_count": None,
        "p90_count": None,
        "p95_count": None,
        "p99_count": None,
        "gini": None,
        "entropy_bits": None,
        "effective_unique": None,
        "hhi": None,
        "top_k_share": None,
        "quantile_method": "none",
    }
    assert StatsAccumulator(top_k=3).top_entries() == []


def test_empty_and_overflow_methods_return_none() -> None:
    empty = StatsAccumulator()
    assert empty.quantile(0.5) is None
    assert empty.gini() is None
    assert empty.entropy_bits() is None
    assert empty.effective_unique() is None
    assert empty.hhi() is None

    overflow = _build(
        [("a", 1), ("b", 2), ("c", 3)], max_distinct_counts=2
    )
    assert overflow.summary()["distribution_detail"] == "coarse"
    assert overflow.quantile(0.5) is None
    assert overflow.gini() is None
    assert overflow.entropy_bits() is None
    assert overflow.effective_unique() is None
    assert overflow.hhi() is None


def test_max_distinct_counts_one_is_accepted() -> None:
    accumulator = _build([("a", 1)], max_distinct_counts=1)
    assert accumulator.summary()["distribution_detail"] == "exact"
    assert accumulator.summary()["distinct_count_values"] == 1
    assert accumulator.quantile(0.5) == 1.0

    accumulator.add("b", 1)
    assert accumulator.summary()["distribution_detail"] == "exact"
    assert accumulator.summary()["distinct_count_values"] == 1

    accumulator.add("c", 2)
    assert accumulator.summary()["distribution_detail"] == "coarse"
    assert accumulator.summary()["distinct_count_values"] is None
    assert accumulator.quantile(0.5) is None


def test_exact_summary_when_distinct_count_table_overflows() -> None:
    accumulator = _build(
        [("k1", 1), ("k2", 2), ("k3", 3), ("k4", 4)],
        top_k=3,
        max_distinct_counts=3,
    )
    assert accumulator.summary() == {
        "unique_hashes": 4,
        "total_observations": 10,
        "min_count": 1,
        "max_count": 4,
        "mean_count": 2.5,
        "stddev_count": 1.118034,
        "coefficient_of_variation": 0.447214,
        "histogram": [
            {"lower": 1, "upper": 1, "keys": 1, "label": "1"},
            {"lower": 2, "upper": 2, "keys": 1, "label": "2"},
            {"lower": 3, "upper": 3, "keys": 1, "label": "3"},
            {"lower": 4, "upper": 7, "keys": 1, "label": "4-7"},
        ],
        "distribution_detail": "coarse",
        "distinct_count_values": None,
        "top_k": 3,
        "median_count": 2.0,
        "p90_count": 4.0,
        "p95_count": 4.0,
        "p99_count": 4.0,
        "gini": None,
        "entropy_bits": None,
        "effective_unique": None,
        "hhi": None,
        "top_k_share": 0.9,
        "quantile_method": "log_histogram",
    }
    assert accumulator.top_entries() == [(4, "k4"), (3, "k3"), (2, "k2")]
    assert accumulator.quantile(0.5) is None


def test_exact_standard_deviation_for_large_close_counts() -> None:
    accumulator = _build([("a", 1_000_000_000), ("b", 1_000_000_001)])
    summary = accumulator.summary()
    assert summary["mean_count"] == 1_000_000_000.5
    assert summary["stddev_count"] == 0.5
    assert summary["coefficient_of_variation"] == 0.0
    assert summary["min_count"] == 1_000_000_000
    assert summary["max_count"] == 1_000_000_001


def test_min_and_max_track_descending_counts() -> None:
    accumulator = _build([("a", 4), ("b", 3), ("c", 2), ("d", 1)])
    summary = accumulator.summary()
    assert summary["min_count"] == 1
    assert summary["max_count"] == 4
    assert summary["mean_count"] == 2.5
    assert summary["total_observations"] == 10


def test_histogram_negative_total_returns_none() -> None:
    histogram = _histogram([1])
    assert histogram.quantile(-1, 0.5) is None


def test_distinct_count_cap_boundary() -> None:
    accumulator = _build(
        [("a", 1), ("b", 2), ("c", 3)], max_distinct_counts=3
    )
    assert accumulator.summary()["distribution_detail"] == "exact"
    assert accumulator.summary()["distinct_count_values"] == 3
    assert accumulator.quantile(0.5) == 2.0

    accumulator.add("d", 4)
    assert accumulator.summary()["distribution_detail"] == "coarse"
    assert accumulator.summary()["distinct_count_values"] is None
    assert accumulator.quantile(0.5) is None


def test_quantile_boundaries_and_duplicate_values() -> None:
    accumulator = _build([("a", 1), ("b", 1), ("c", 1), ("d", 10)])
    assert accumulator.quantile(0.0) == 1.0
    assert accumulator.quantile(0.25) == 1.0
    assert accumulator.quantile(0.5) == 1.0
    assert accumulator.quantile(0.75) == 1.0
    assert accumulator.quantile(0.8) == 10.0
    assert accumulator.quantile(0.99) == 10.0
    assert accumulator.quantile(1.0) == 10.0
    with pytest.raises(ValueError):
        accumulator.quantile(-0.01)
    with pytest.raises(ValueError):
        accumulator.quantile(1.01)


def test_top_k_ties_share_and_zero_k() -> None:
    accumulator = StatsAccumulator(top_k=3)
    for key, count in [("d", 5), ("c", 5), ("b", 5), ("a", 5), ("big", 100)]:
        accumulator.add(key, count)
    assert accumulator.top_entries() == [(100, "big"), (5, "a"), (5, "b")]
    assert accumulator.summary()["top_k_share"] == 0.916667

    empty_top = StatsAccumulator(top_k=0)
    empty_top.add("a", 1)
    assert empty_top.top_entries() == []
    assert empty_top.summary()["top_k_share"] is None


def test_top_entry_equal_entries_are_not_less_than_each_other() -> None:
    left = _TopEntry(5, "a")
    right = _TopEntry(5, "a")
    assert (left < right) is False
    assert (right < left) is False


def test_max_count_is_not_rewritten_for_equal_count() -> None:
    class TrackingAccumulator(StatsAccumulator):
        def __init__(self) -> None:
            self.max_count_writes = 0
            super().__init__()

        @property
        def max_count(self) -> int:
            return self._max_count

        @max_count.setter
        def max_count(self, value: int) -> None:
            self.max_count_writes += 1
            self._max_count = value

    accumulator = TrackingAccumulator()
    accumulator.add("a", 5)
    assert accumulator.max_count_writes == 2
    accumulator.add("b", 5)
    assert accumulator.max_count == 5
    assert accumulator.max_count_writes == 2


def test_histogram_bounds_exact() -> None:
    assert LogHistogram.bounds(0) == (1, 1)
    assert LogHistogram.bounds(1) == (2, 2)
    assert LogHistogram.bounds(2) == (3, 3)
    assert LogHistogram.bounds(3) == (4, 7)
    assert LogHistogram.bounds(4) == (8, 15)
    assert LogHistogram.bounds(63) == (2**62, 2**63 - 1)


def test_histogram_index_uses_strict_less_than_at_boundary() -> None:
    class BoundaryProbe:
        def __lt__(self, other: object) -> bool:
            return False

        def __le__(self, other: object) -> bool:
            return True

        def bit_length(self) -> int:
            return 31

        def __sub__(self, other: object) -> int:
            return 99

    # The exact bucket cutover must use ``<``, not ``<=``.
    assert LogHistogram._index(BoundaryProbe()) == 31


def test_histogram_buckets_are_exact() -> None:
    values = [1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 32, 63, 64, 127, 128, 1000, 2**62, 2**63 - 1]
    histogram = _histogram(values)
    assert histogram.as_list() == [
        {"lower": 1, "upper": 1, "keys": 1, "label": "1"},
        {"lower": 2, "upper": 2, "keys": 1, "label": "2"},
        {"lower": 3, "upper": 3, "keys": 1, "label": "3"},
        {"lower": 4, "upper": 7, "keys": 3, "label": "4-7"},
        {"lower": 8, "upper": 15, "keys": 2, "label": "8-15"},
        {"lower": 16, "upper": 31, "keys": 3, "label": "16-31"},
        {"lower": 32, "upper": 63, "keys": 2, "label": "32-63"},
        {"lower": 64, "upper": 127, "keys": 2, "label": "64-127"},
        {"lower": 128, "upper": 255, "keys": 1, "label": "128-255"},
        {"lower": 512, "upper": 1023, "keys": 1, "label": "512-1023"},
        {
            "lower": 2**62,
            "upper": 2**63 - 1,
            "keys": 2,
            "label": "4611686018427387904-9223372036854775807",
        },
    ]


def test_histogram_cap_merges_and_quantiles_are_exact() -> None:
    histogram = _histogram([1, 2, 3, 4, 8, 1000], max_buckets=4)
    assert histogram.as_list() == [
        {"lower": 1, "upper": 1, "keys": 1, "label": "1"},
        {"lower": 2, "upper": 2, "keys": 1, "label": "2"},
        {"lower": 3, "upper": 3, "keys": 1, "label": "3"},
        {"lower": 4, "upper": 1000, "keys": 3, "label": "4-1000"},
    ]
    assert histogram.quantile(6, 0.0) == 1.0
    assert histogram.quantile(6, 0.5) == 3.0
    assert histogram.quantile(6, 0.9) == 331.45
    assert histogram.quantile(6, 0.95) == 575.71
    assert histogram.quantile(6, 0.99) == 895.45
    assert histogram.quantile(6, 1.0) == 1000.0


def test_histogram_interpolation_is_exact() -> None:
    histogram = _histogram([4, 7])
    assert histogram.quantile(2, 0.0) == 4.0
    assert histogram.quantile(2, 0.25) == 4.6
    assert histogram.quantile(2, 0.5) == 5.29
    assert histogram.quantile(2, 0.75) == 6.09
    assert histogram.quantile(2, 1.0) == 7.0


def test_histogram_empty_and_zero_key_quantiles() -> None:
    histogram = LogHistogram()
    assert histogram.as_list() == []
    assert histogram.quantile(0, 0.5) is None
    histogram.add(1)
    assert histogram.quantile(0, 0.5) is None


def test_invalid_arguments() -> None:
    with pytest.raises(ValueError) as top_k_error:
        StatsAccumulator(top_k=-1)
    assert str(top_k_error.value) == "top_k must be >= 0"

    with pytest.raises(ValueError) as max_distinct_error:
        StatsAccumulator(max_distinct_counts=0)
    assert str(max_distinct_error.value) == "max_distinct_counts must be >= 1"

    with pytest.raises(ValueError) as count_error:
        StatsAccumulator().add("a", 0)
    assert str(count_error.value) == "count must be >= 1"
