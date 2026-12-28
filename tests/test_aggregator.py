"""Tests for bounded-memory aggregation and the external merge."""

from __future__ import annotations

import os
import random
from pathlib import Path
from typing import Dict, List

import pytest

from breach_analyzer.aggregator import BoundedAggregator, _read_run
from breach_analyzer.errors import ConfigurationError


def reference_totals(pairs: List[tuple]) -> Dict[str, int]:
    totals: Dict[str, int] = {}
    for key, count in pairs:
        totals[key] = totals.get(key, 0) + count
    return totals


def random_pairs(seed: int, unique: int, extra: int) -> List[tuple]:
    rng = random.Random(seed)
    keys = [f"k{index:05d}" for index in range(unique)]
    pairs = [(key, rng.randint(1, 50)) for key in keys]
    for _ in range(extra):
        pairs.append((rng.choice(keys), rng.randint(1, 9)))
    return pairs


@pytest.mark.parametrize("cap", [1, 2, 7, 64, 10_000])
def test_spilled_result_equals_in_memory_result(cap: int) -> None:
    pairs = random_pairs(seed=11, unique=200, extra=300)
    expected = reference_totals(pairs)
    with BoundedAggregator(max_unique_in_memory=cap) as aggregator:
        aggregator.extend(pairs)
        result = dict(aggregator.finish())
    assert result == expected


def test_output_is_ordered_by_key() -> None:
    pairs = random_pairs(seed=3, unique=50, extra=50)
    with BoundedAggregator(max_unique_in_memory=4) as aggregator:
        aggregator.extend(pairs)
        keys = [key for key, _ in aggregator.finish()]
    assert keys == sorted(keys)


def test_spills_are_reported_and_bounded() -> None:
    pairs = random_pairs(seed=5, unique=500, extra=0)
    with BoundedAggregator(max_unique_in_memory=25) as aggregator:
        aggregator.extend(pairs)
        list(aggregator.finish())
        stats = aggregator.stats
    assert stats.spills == 20
    assert stats.runs_created >= 20
    assert stats.peak_buffer_entries <= 25
    assert stats.bytes_spilled > 0


def test_no_spill_when_dataset_fits() -> None:
    with BoundedAggregator(max_unique_in_memory=1000) as aggregator:
        aggregator.extend([("a", 1), ("b", 2)])
        assert dict(aggregator.finish()) == {"a": 1, "b": 2}
        assert aggregator.stats.spills == 0
        assert aggregator.stats.merge_rounds == 0


def test_duplicate_events_are_counted_within_buffer() -> None:
    with BoundedAggregator(max_unique_in_memory=100) as aggregator:
        aggregator.extend([("a", 1), ("a", 2), ("a", 3)])
        assert dict(aggregator.finish()) == {"a": 6}
        assert aggregator.stats.duplicate_events == 2
        assert aggregator.stats.duplicate_groups == 1


def test_duplicate_events_are_counted_across_runs() -> None:
    with BoundedAggregator(max_unique_in_memory=1) as aggregator:
        aggregator.extend([("a", 1), ("b", 1), ("a", 2), ("b", 2)])
        assert dict(aggregator.finish()) == {"a": 3, "b": 3}
        assert aggregator.stats.duplicate_events == 2
        assert aggregator.stats.duplicate_groups == 2


def test_multi_round_merge_with_small_fan_in() -> None:
    pairs = random_pairs(seed=9, unique=120, extra=200)
    expected = reference_totals(pairs)
    with BoundedAggregator(max_unique_in_memory=3, merge_fan_in=2) as aggregator:
        aggregator.extend(pairs)
        result = dict(aggregator.finish())
        assert aggregator.stats.merge_rounds >= 1
    assert result == expected


def test_zero_count_is_accepted_and_ignored_by_parser_contract() -> None:
    with BoundedAggregator() as aggregator:
        aggregator.add("a", 0)
        assert dict(aggregator.finish()) == {"a": 0}


def test_negative_count_is_rejected() -> None:
    with BoundedAggregator() as aggregator:
        with pytest.raises(ConfigurationError):
            aggregator.add("a", -1)


def test_aggregator_is_single_use() -> None:
    aggregator = BoundedAggregator()
    aggregator.add("a", 1)
    list(aggregator.finish())
    with pytest.raises(ConfigurationError):
        aggregator.add("b", 1)
    with pytest.raises(ConfigurationError):
        list(aggregator.finish())
    aggregator.close()


def test_closed_aggregator_rejects_use() -> None:
    aggregator = BoundedAggregator()
    aggregator.close()
    with pytest.raises(ConfigurationError):
        aggregator.add("a", 1)


@pytest.mark.parametrize(
    "kwargs",
    [{"max_unique_in_memory": 0}, {"merge_fan_in": 1}],
)
def test_invalid_configuration(kwargs: dict) -> None:
    with pytest.raises(ConfigurationError):
        BoundedAggregator(**kwargs)


def test_owned_temp_directory_is_removed() -> None:
    aggregator = BoundedAggregator(max_unique_in_memory=2)
    temp_dir = aggregator.temp_dir
    aggregator.extend(random_pairs(seed=1, unique=10, extra=0))
    list(aggregator.finish())
    assert os.path.isdir(temp_dir)
    aggregator.close()
    assert not os.path.isdir(temp_dir)


def test_external_temp_dir_keeps_directory_but_removes_runs(tmp_path: Path) -> None:
    aggregator = BoundedAggregator(max_unique_in_memory=2, temp_dir=str(tmp_path))
    aggregator.extend(random_pairs(seed=2, unique=10, extra=0))
    list(aggregator.finish())
    assert any(name.endswith(".tsv") for name in os.listdir(tmp_path))
    aggregator.close()
    assert os.path.isdir(tmp_path)
    assert not any(name.endswith(".tsv") for name in os.listdir(tmp_path))


def test_run_files_are_sorted_and_ascii(tmp_path: Path) -> None:
    aggregator = BoundedAggregator(max_unique_in_memory=4, temp_dir=str(tmp_path))
    aggregator.extend([("d", 1), ("b", 1), ("c", 1), ("a", 1), ("e", 1)])
    list(aggregator.finish())
    run_files = sorted(name for name in os.listdir(tmp_path) if name.endswith(".tsv"))
    assert run_files
    keys = [key for key, _total, _records in _read_run(str(tmp_path / run_files[0]))]
    assert keys == sorted(keys)
    for name in run_files:
        (tmp_path / name).read_bytes().decode("ascii")
    aggregator.close()


def test_as_sorted_list_matches_finish() -> None:
    pairs = random_pairs(seed=13, unique=30, extra=40)
    aggregator = BoundedAggregator(max_unique_in_memory=5)
    aggregator.extend(pairs)
    result = aggregator.as_sorted_list()
    aggregator.close()
    assert dict(result) == reference_totals(pairs)
