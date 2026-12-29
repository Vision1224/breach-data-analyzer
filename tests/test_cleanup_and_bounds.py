"""Spill cleanup problems are reported, and the documented run-path bound holds."""

from __future__ import annotations

import math
import os

from breach_analyzer.aggregator import BoundedAggregator
from breach_analyzer.analysis import AnalysisOptions, analyze


def _write_dataset(path, records):
    path.write_text("".join(f"{index % 40:040x}:1\n" for index in range(records)))


def _deny_removal(monkeypatch):
    real_remove = os.remove

    def remove(target, *args, **kwargs):
        if str(target).endswith(".tsv"):
            raise PermissionError(13, "Permission denied", str(target))
        return real_remove(target, *args, **kwargs)

    monkeypatch.setattr(os, "remove", remove)


def test_spill_files_that_cannot_be_removed_are_reported(tmp_path, monkeypatch):
    data = tmp_path / "data.txt"
    _write_dataset(data, 200)
    spill = tmp_path / "spill"
    spill.mkdir()
    _deny_removal(monkeypatch)

    report = analyze(AnalysisOptions(paths=[str(data)], temp_dir=str(spill),
                                     max_unique_in_memory=10))

    assert report["aggregation"]["unique_hashes"] == 40
    assert any("spill file(s) could not be removed" in item for item in report["warnings"])


def test_a_clean_run_reports_no_cleanup_problem(tmp_path):
    data = tmp_path / "data.txt"
    _write_dataset(data, 200)
    spill = tmp_path / "spill"
    spill.mkdir()

    report = analyze(AnalysisOptions(paths=[str(data)], temp_dir=str(spill),
                                     max_unique_in_memory=10))

    assert not any("could not be removed" in item for item in report["warnings"])
    assert list(spill.iterdir()) == []


def test_files_already_gone_are_not_a_cleanup_problem(tmp_path):
    spill = tmp_path / "spill"
    spill.mkdir()
    aggregator = BoundedAggregator(max_unique_in_memory=2, temp_dir=str(spill))
    aggregator.extend([("aa", 1), ("bb", 1)])
    for child in spill.iterdir():
        child.unlink()

    aggregator.close()

    assert aggregator.cleanup_failures == 0


def test_repeated_keys_make_runs_per_record_not_per_distinct_key(tmp_path):
    aggregator = BoundedAggregator(max_unique_in_memory=2, temp_dir=str(tmp_path))
    records = [("aa", 1), ("bb", 1)] * 100
    aggregator.extend(records)

    assert aggregator.stats.spills == math.ceil(len(records) / 2)
    aggregator.close()
