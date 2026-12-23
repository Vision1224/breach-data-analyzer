"""OH-14 bounded-processing verification for the external-merge aggregator.

These tests use only *synthetic* hexadecimal fixtures built in-process from a
seeded PRNG; nothing here reads or writes real credential material. They pin the
four properties the OH-14 assignment verifies:

1. external-merge bounds — the resident buffer and the number of concurrently
   open run files stay within their configured limits;
2. deterministic aggregation — spilled and in-memory runs yield identical
   results and identical statistics, and duplicate counters are exact for every
   merge shape;
3. temporary-file cleanup — run and merge files disappear on the normal path;
4. failure recovery — a write or read error mid-run still cleans up, and cleanup
   never raises when the temp directory has already been removed.

They also pin the bounded-processing fix for duplicate *group* accounting: the
counters are exact without keeping a resident set of every duplicated key.
"""

from __future__ import annotations

import gc
import hashlib
import random
import shutil
import tracemalloc
from pathlib import Path
from typing import Dict, List, Tuple

import pytest

from breach_analyzer import aggregator as agg_mod
from breach_analyzer.aggregator import BoundedAggregator
from breach_analyzer.analysis import AnalysisOptions, analyze
from breach_analyzer.reporting import render_json


# --------------------------------------------------------------- fixtures
def _hex_key(index: int) -> str:
    """Deterministic synthetic 64-character hexadecimal digest."""
    return hashlib.sha256(f"oh14:{index}".encode("utf-8")).hexdigest()


def _hex_pairs(unique: int, extra: int, seed: int) -> List[Tuple[str, int]]:
    """``unique`` keys at a base weight plus ``extra`` duplicate records."""
    rng = random.Random(seed)
    keys = [_hex_key(index) for index in range(unique)]
    pairs: List[Tuple[str, int]] = [(key, rng.randint(1, 50)) for key in keys]
    for _ in range(extra):
        pairs.append((rng.choice(keys), rng.randint(1, 9)))
    return pairs


def _reference(pairs: List[Tuple[str, int]]) -> Tuple[Dict[str, int], int, int]:
    """Totals, duplicate-group count and duplicate-event count, computed naively."""
    totals: Dict[str, int] = {}
    adds: Dict[str, int] = {}
    for key, count in pairs:
        totals[key] = totals.get(key, 0) + count
        adds[key] = adds.get(key, 0) + 1
    groups = sum(1 for seen in adds.values() if seen >= 2)
    events = sum(seen - 1 for seen in adds.values())
    return totals, groups, events


def _write_dataset(path: Path, pairs: List[Tuple[str, int]]) -> None:
    path.write_text("".join(f"{key}:{count}\n" for key, count in pairs), encoding="ascii")


# --------------------------------------------------------------- bounds
@pytest.mark.parametrize("cap", [1, 2, 3, 7, 64, 10_000])
@pytest.mark.parametrize("fan_in", [2, 3, 32])
def test_duplicate_counters_are_exact_for_every_merge_shape(cap: int, fan_in: int) -> None:
    pairs = _hex_pairs(unique=200, extra=400, seed=14)
    totals, groups, events = _reference(pairs)
    with BoundedAggregator(max_unique_in_memory=cap, merge_fan_in=fan_in) as aggregator:
        aggregator.extend(pairs)
        result = dict(aggregator.finish())
        stats = aggregator.stats
    assert result == totals
    assert stats.duplicate_groups == groups
    assert stats.duplicate_events == events
    assert stats.peak_buffer_entries <= cap


def test_merge_fan_in_bounds_concurrent_run_readers(monkeypatch) -> None:
    """The merge opens at most ``merge_fan_in`` run files at any moment."""
    real_read_run = agg_mod._read_run
    live = {"now": 0, "max": 0}

    def counting_read_run(path: str):
        live["now"] += 1
        live["max"] = max(live["max"], live["now"])
        try:
            yield from real_read_run(path)
        finally:
            live["now"] -= 1

    monkeypatch.setattr(agg_mod, "_read_run", counting_read_run)
    pairs = _hex_pairs(unique=200, extra=0, seed=3)
    with BoundedAggregator(max_unique_in_memory=1, merge_fan_in=4) as aggregator:
        aggregator.extend(pairs)
        result = dict(aggregator.finish())
        assert aggregator.stats.merge_rounds >= 1
        assert aggregator.stats.peak_buffer_entries <= 1
    assert result == dict(pairs)
    assert 2 <= live["max"] <= 4
    assert live["now"] == 0


def _peak_bytes(adds_per_key: int, unique: int = 20_000, cap: int = 64) -> int:
    gc.collect()
    aggregator = BoundedAggregator(max_unique_in_memory=cap)
    tracemalloc.start()
    try:
        for index in range(unique):
            for _ in range(adds_per_key):
                aggregator.add(_hex_key(index), 1)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
        aggregator.close()
    return peak


def test_duplicate_tracking_uses_bounded_memory() -> None:
    """Duplicates must not retain a resident set of every duplicated key."""
    unique_peak = _peak_bytes(adds_per_key=1)
    duplicate_peak = _peak_bytes(adds_per_key=2)
    # The previous implementation held a set of all ~20 000 duplicated keys
    # (~3 MiB); bounded tracking adds no structure that scales with distinct keys.
    assert duplicate_peak <= unique_peak + 512 * 1024
    assert duplicate_peak < 2 * 1024 * 1024


# --------------------------------------------------------------- determinism
def test_spilled_and_in_memory_statistics_are_identical(tmp_path: Path) -> None:
    pairs = _hex_pairs(unique=500, extra=1500, seed=21)
    dataset = tmp_path / "synthetic.txt"
    _write_dataset(dataset, pairs)

    spilled = analyze(
        AnalysisOptions(
            paths=[str(dataset)], max_unique_in_memory=16, merge_fan_in=4, deterministic=True
        )
    )
    in_memory = analyze(
        AnalysisOptions(paths=[str(dataset)], max_unique_in_memory=100_000, deterministic=True)
    )

    assert spilled["aggregation"]["spills"] > 0
    assert in_memory["aggregation"]["spills"] == 0
    assert spilled["frequency"] == in_memory["frequency"]
    for field in ("unique_hashes", "total_observations", "duplicate_groups", "duplicate_events"):
        assert spilled["aggregation"][field] == in_memory["aggregation"][field]


def test_deterministic_reports_are_byte_stable(tmp_path: Path) -> None:
    pairs = _hex_pairs(unique=300, extra=600, seed=7)
    dataset = tmp_path / "synthetic.txt"
    _write_dataset(dataset, pairs)
    options = AnalysisOptions(
        paths=[str(dataset)], max_unique_in_memory=32, merge_fan_in=2, deterministic=True
    )
    assert render_json(analyze(options)) == render_json(analyze(options))


# --------------------------------------------------------------- cleanup
def test_run_files_carry_record_counts_and_stay_sorted_ascii(tmp_path: Path) -> None:
    temp_dir = tmp_path / "spill"
    temp_dir.mkdir()
    aggregator = BoundedAggregator(max_unique_in_memory=4, temp_dir=str(temp_dir))
    aggregator.extend(_hex_pairs(unique=50, extra=100, seed=9))
    list(aggregator.finish())

    run_files = sorted(temp_dir.glob("run-*.tsv"))
    assert run_files
    for run_file in run_files:
        keys = []
        for line in run_file.read_bytes().decode("ascii").splitlines():
            key, total, records = line.split("\t")
            assert int(total) >= 0
            assert int(records) >= 1
            keys.append(key)
        assert keys == sorted(keys)

    aggregator.close()
    assert not any(temp_dir.glob("*.tsv"))


def test_owned_temp_dir_is_removed_on_failure() -> None:
    aggregator = BoundedAggregator(max_unique_in_memory=2)
    temp_dir = Path(aggregator.temp_dir)
    for index in range(10):
        aggregator.add(_hex_key(index), 1)
    run = sorted(temp_dir.glob("run-*.tsv"))[0]
    run.write_bytes(b"corrupt\tnotanint\t1\n")
    with pytest.raises(ValueError):
        list(aggregator.finish())
    aggregator.close()
    assert not temp_dir.exists()


def test_spill_write_failure_is_cleaned_up(tmp_path: Path) -> None:
    temp_dir = tmp_path / "spill"
    temp_dir.mkdir()
    aggregator = BoundedAggregator(max_unique_in_memory=2, temp_dir=str(temp_dir))
    real_write_run = aggregator._write_run
    calls = {"n": 0}

    def flaky_write_run(path: str, triples):
        calls["n"] += 1
        if calls["n"] == 3:
            Path(path).write_bytes(b"partial\t1\t1\n")
            raise OSError("simulated disk full")
        return real_write_run(path, triples)

    aggregator._write_run = flaky_write_run  # type: ignore[method-assign]
    with pytest.raises(OSError):
        for index in range(20):
            aggregator.add(_hex_key(index), 1)
    assert any(temp_dir.glob("*.tsv"))
    aggregator.close()
    assert not any(temp_dir.glob("*.tsv"))


def test_merge_read_failure_is_cleaned_up(tmp_path: Path) -> None:
    temp_dir = tmp_path / "spill"
    temp_dir.mkdir()
    aggregator = BoundedAggregator(max_unique_in_memory=2, temp_dir=str(temp_dir))
    for index in range(10):
        aggregator.add(_hex_key(index), 1)
    sorted(temp_dir.glob("run-*.tsv"))[0].write_bytes(b"corrupt\tnotanint\t1\n")
    with pytest.raises(ValueError):
        list(aggregator.finish())
    aggregator.close()
    assert not any(temp_dir.glob("*.tsv"))


# --------------------------------------------------------------- failure recovery
def test_close_tolerates_temp_dir_removed_by_external_actor(tmp_path: Path) -> None:
    temp_dir = tmp_path / "spill"
    temp_dir.mkdir()
    aggregator = BoundedAggregator(max_unique_in_memory=2, temp_dir=str(temp_dir))
    aggregator.extend([(_hex_key(index), 1) for index in range(5)])
    list(aggregator.finish())
    shutil.rmtree(temp_dir)

    aggregator.close()  # must not raise
    aggregator.close()  # idempotent


def test_analyze_recovers_when_temp_dir_vanishes(tmp_path: Path, monkeypatch) -> None:
    pairs = _hex_pairs(unique=50, extra=0, seed=2)
    dataset = tmp_path / "synthetic.txt"
    _write_dataset(dataset, pairs)
    spill = tmp_path / "spill"
    spill.mkdir()

    real_merge_all = BoundedAggregator._merge_all

    def merge_then_remove(self):
        yield from real_merge_all(self)
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    monkeypatch.setattr(BoundedAggregator, "_merge_all", merge_then_remove)
    report = analyze(
        AnalysisOptions(
            paths=[str(dataset)],
            max_unique_in_memory=5,
            temp_dir=str(spill),
            deterministic=True,
        )
    )
    assert report["aggregation"]["unique_hashes"] == 50
