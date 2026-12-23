"""Tests for the statistical accumulators."""

from __future__ import annotations

import math

import pytest

from breach_analyzer.stats import LogHistogram, StatsAccumulator


def build(counts: dict) -> StatsAccumulator:
    accumulator = StatsAccumulator(top_k=10)
    for key, count in counts.items():
        accumulator.add(key, count)
    return accumulator


def test_totals_and_extremes() -> None:
    accumulator = build({"a": 1, "b": 4, "c": 1000})
    summary = accumulator.summary()
    assert summary["unique_hashes"] == 3
    assert summary["total_observations"] == 1005
    assert summary["min_count"] == 1
    assert summary["max_count"] == 1000
    assert summary["mean_count"] == pytest.approx(335.0)


def test_standard_deviation_is_population_based() -> None:
    accumulator = build({"a": 2, "b": 4, "c": 4, "d": 4, "e": 5, "f": 5, "g": 7, "h": 9})
    assert accumulator.summary()["stddev_count"] == pytest.approx(2.0, abs=1e-6)


def test_nearest_rank_quantiles() -> None:
    values = list(range(1, 11))
    accumulator = build({f"k{index}": value for index, value in enumerate(values)})
    assert accumulator.quantile(0.5) == 5.0
    assert accumulator.quantile(0.9) == 9.0
    assert accumulator.quantile(1.0) == 10.0
    with pytest.raises(ValueError):
        accumulator.quantile(1.5)


def test_quantile_with_duplicates() -> None:
    accumulator = build({"a": 1, "b": 1, "c": 1, "d": 10})
    assert accumulator.quantile(0.5) == 1.0
    assert accumulator.quantile(0.8) == 10.0


def test_gini_of_equal_distribution_is_zero() -> None:
    accumulator = build({f"k{index}": 5 for index in range(50)})
    assert accumulator.gini() == pytest.approx(0.0, abs=1e-9)


def test_gini_matches_brute_force() -> None:
    values = [1, 1, 2, 4, 9, 20]
    accumulator = build({f"k{index}": value for index, value in enumerate(values)})
    n = len(values)
    total = sum(values)
    brute = sum(abs(a - b) for a in values for b in values) / (2 * n * n * (total / n))
    assert accumulator.gini() == pytest.approx(brute, abs=1e-6)


def test_gini_of_single_key_is_zero() -> None:
    accumulator = build({"only": 7})
    assert accumulator.gini() == pytest.approx(0.0, abs=1e-9)


def test_entropy_and_effective_unique() -> None:
    accumulator = build({"a": 1, "b": 1, "c": 2, "d": 4})
    assert accumulator.entropy_bits() == pytest.approx(1.75)
    assert accumulator.effective_unique() == pytest.approx(2**1.75, abs=0.01)


def test_entropy_of_uniform_distribution() -> None:
    accumulator = build({f"k{index}": 3 for index in range(8)})
    assert accumulator.entropy_bits() == pytest.approx(3.0)


def test_hhi_scale() -> None:
    accumulator = build({"a": 1, "b": 1, "c": 2, "d": 4})
    assert accumulator.hhi() == pytest.approx(3437.5, abs=1e-4)
    single = build({"only": 10})
    assert single.hhi() == pytest.approx(10_000.0)


def test_top_k_is_bounded_and_ordered() -> None:
    accumulator = StatsAccumulator(top_k=3)
    for index, count in enumerate([5, 50, 1, 30, 20]):
        accumulator.add(f"k{index}", count)
    assert accumulator.top_entries() == [(50, "k1"), (30, "k3"), (20, "k4")]
    summary = accumulator.summary()
    assert summary["top_k_share"] == pytest.approx(100 / 106, abs=1e-6)


def test_top_k_ties_are_broken_by_key() -> None:
    accumulator = StatsAccumulator(top_k=2)
    for key in ("d", "c", "b", "a"):
        accumulator.add(key, 5)
    assert accumulator.top_entries() == [(5, "a"), (5, "b")]


def test_histogram_buckets_cover_all_values() -> None:
    histogram = LogHistogram()
    for value in (1, 2, 3, 4, 5, 7, 8, 9, 1000, 2**62):
        histogram.add(value)
    buckets = {bucket["label"]: bucket["keys"] for bucket in histogram.as_list()}
    assert buckets["1"] == 1
    assert buckets["4-7"] == 3
    assert buckets["8-15"] == 2
    assert "4611686018427387904-9223372036854775807" in buckets


def test_histogram_is_capped() -> None:
    histogram = LogHistogram(max_buckets=4)
    for value in range(1, 5000):
        histogram.add(value)
    assert len(histogram.buckets) <= 4


def test_histogram_quantile_interpolation() -> None:
    histogram = LogHistogram()
    for _ in range(100):
        histogram.add(1)
    assert histogram.quantile(100, 0.5) == 1.0
    assert histogram.quantile(0, 0.5) is None


def test_distinct_count_overflow_switches_to_coarse_mode() -> None:
    accumulator = StatsAccumulator(top_k=5, max_distinct_counts=3)
    for index in range(20):
        accumulator.add(f"k{index}", index + 1)
    summary = accumulator.summary()
    assert summary["distribution_detail"] == "coarse"
    assert summary["quantile_method"] == "log_histogram"
    assert summary["gini"] is None
    assert summary["entropy_bits"] is None
    assert summary["distinct_count_values"] is None
    assert summary["median_count"] is not None
    assert accumulator.quantile(0.5) is None


def test_empty_accumulator_summary() -> None:
    summary = StatsAccumulator().summary()
    assert summary["unique_hashes"] == 0
    assert summary["min_count"] is None
    assert summary["median_count"] is None
    assert summary["quantile_method"] == "none"
    assert summary["histogram"] == []


def test_invalid_arguments() -> None:
    with pytest.raises(ValueError):
        StatsAccumulator(top_k=-1)
    with pytest.raises(ValueError):
        StatsAccumulator(max_distinct_counts=0)
    with pytest.raises(ValueError):
        StatsAccumulator().add("a", 0)


def test_summary_is_json_serialisable() -> None:
    import json

    accumulator = build({"a": 1, "b": 2})
    payload = json.dumps(accumulator.summary())
    assert '"unique_hashes": 2' in payload


def test_mean_equals_weighted_total() -> None:
    accumulator = build({"a": 3, "b": 5})
    assert accumulator.summary()["mean_count"] == pytest.approx(4.0)
    assert math.isclose(accumulator.summary()["coefficient_of_variation"], 0.25, rel_tol=1e-6)
