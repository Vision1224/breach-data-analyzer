"""Spill cleanup problems are reported, and the documented run-path bound holds."""

from __future__ import annotations

import errno
import json
import math
import os
import shutil
import tempfile

import pytest

from breach_analyzer import aggregator as aggregator_module
from breach_analyzer.aggregator import BoundedAggregator
from breach_analyzer.analysis import AnalysisOptions, analyze
from breach_analyzer.cli import main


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
    assert any("could not be removed" in item for item in report["warnings"])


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


def _run_files(directory):
    return [name for name in os.listdir(directory) if name.endswith(".tsv")]


def test_merge_rounds_do_not_keep_their_inputs_on_disk(tmp_path):
    aggregator = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(tmp_path), merge_fan_in=2)
    aggregator.extend((f"{index:040x}", 1) for index in range(256))
    on_disk_before = sum(os.path.getsize(tmp_path / n) for n in _run_files(tmp_path))

    merged = aggregator.finish()
    next(merged)
    on_disk = sum(os.path.getsize(tmp_path / n) for n in _run_files(tmp_path))

    assert on_disk <= on_disk_before
    assert len(_run_files(tmp_path)) <= 2
    assert sum(1 for _ in merged) == 255
    aggregator.close()


def test_files_left_behind_are_reclaimed_by_a_later_run(tmp_path, monkeypatch):
    first = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(tmp_path))
    first.extend([("aa", 1), ("bb", 1)])
    with monkeypatch.context() as patch:
        _deny_removal(patch)
        first.close()
    assert first.cleanup_failures == 2
    assert len(_run_files(tmp_path)) == 2

    monkeypatch.setattr(aggregator_module, "_owner_is_alive", lambda path: False)
    BoundedAggregator(temp_dir=str(tmp_path)).close()

    assert os.listdir(tmp_path) == []


def test_the_warning_gives_the_exact_count_and_directory(tmp_path, monkeypatch):
    data = tmp_path / "data.txt"
    _write_dataset(data, 40)
    spill = tmp_path / "spill"
    _deny_removal(monkeypatch)

    report = analyze(AnalysisOptions(paths=[str(data)], temp_dir=str(spill),
                                     max_unique_in_memory=10))

    left = len(_run_files(spill))
    assert left > 0
    assert any(
        item.startswith(f"{left} spill file(s) in {spill} could not be removed")
        for item in report["warnings"]
    ), report["warnings"]


def test_the_private_directory_failure_is_counted(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "rmtree", lambda *args, **kwargs: None)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    aggregator = BoundedAggregator(max_unique_in_memory=1)
    aggregator.extend([("aa", 1), ("bb", 1), ("cc", 1)])

    aggregator.close()

    assert aggregator.cleanup_failures == 3


def test_a_failed_run_still_says_what_it_left_behind(tmp_path, monkeypatch, caplog):
    data = tmp_path / "data.txt"
    _write_dataset(data, 40)
    spill = tmp_path / "spill"
    _deny_removal(monkeypatch)

    code = main(["analyze", str(data), str(tmp_path / "missing.txt"), "--temp-dir", str(spill),
                 "--max-memory-keys", "10", "--quiet"])

    assert code == 1
    assert f"in {spill} could not be removed" in caplog.text


@pytest.mark.parametrize(
    "extra, message",
    [
        (["--temp-dir", "data.txt"], "temp dir is not a directory"),
        (["--issues-limit", "-1"], "issues_limit must be >= 0"),
    ],
)
def test_bad_options_are_refused(tmp_path, monkeypatch, capsys, extra, message):
    monkeypatch.chdir(tmp_path)
    _write_dataset(tmp_path / "data.txt", 40)

    assert main(["analyze", "data.txt", *extra, "--quiet"]) == 1
    assert message in capsys.readouterr().err


def test_a_binary_file_is_an_invalid_report(tmp_path, capsys):
    path = tmp_path / "report.json"
    path.write_bytes(b"\x80\x81\x82")

    assert main(["validate-report", str(path)]) == 4
    assert "not valid JSON" in capsys.readouterr().err


def test_a_failed_reclaim_keeps_the_marker_for_the_next_run(tmp_path, monkeypatch):
    monkeypatch.setattr(aggregator_module, "_owner_is_alive", lambda path: False)
    first = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(tmp_path))
    first.extend([("aa", 1), ("bb", 1)])
    with monkeypatch.context() as patch:
        _deny_removal(patch)
        first.close()
        BoundedAggregator(temp_dir=str(tmp_path)).close()
    assert len(_run_files(tmp_path)) == 2

    BoundedAggregator(temp_dir=str(tmp_path)).close()

    assert os.listdir(tmp_path) == []


def test_a_marker_we_may_not_read_counts_as_alive(tmp_path, monkeypatch):
    marker = tmp_path / "owner-x.json"
    marker.write_text("{}")

    def denied(*args, **kwargs):
        raise PermissionError(13, "Permission denied", str(marker))

    monkeypatch.setattr("builtins.open", denied)

    assert aggregator_module._owner_is_alive(str(marker))


def test_a_partly_failed_reclaim_keeps_the_marker(tmp_path, monkeypatch):
    monkeypatch.setattr(aggregator_module, "_owner_is_alive", lambda path: False)
    first = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(tmp_path))
    first.extend([("aa", 1), ("bb", 1)])
    with monkeypatch.context() as patch:
        _deny_removal(patch)
        first.close()
    stuck = sorted(_run_files(tmp_path))[0]
    real_remove = os.remove

    def remove(target, *args, **kwargs):
        if str(target).endswith(stuck):
            raise PermissionError(13, "Permission denied", str(target))
        return real_remove(target, *args, **kwargs)

    monkeypatch.setattr(os, "remove", remove)
    BoundedAggregator(temp_dir=str(tmp_path)).close()

    assert _run_files(tmp_path) == [stuck]
    assert any(name.startswith("owner-") for name in os.listdir(tmp_path))


@pytest.mark.parametrize("error", [errno.EMFILE, errno.EIO, errno.ESTALE])
def test_a_marker_that_cannot_be_read_right_now_counts_as_alive(tmp_path, monkeypatch, error):
    def failing(*args, **kwargs):
        raise OSError(error, os.strerror(error))

    monkeypatch.setattr("builtins.open", failing)

    assert aggregator_module._owner_is_alive(str(tmp_path / "owner-x.json"))


def test_the_marker_appears_only_when_complete(tmp_path, monkeypatch):
    seen = []
    real_replace = os.replace

    def replace(source, target):
        with open(source, encoding="utf-8") as handle:
            seen.append((os.path.basename(target), json.load(handle)["pid"]))
        real_replace(source, target)

    monkeypatch.setattr(os, "replace", replace)
    BoundedAggregator(temp_dir=str(tmp_path)).close()

    assert seen and seen[0][0].startswith("owner-") and seen[0][1] == os.getpid()


def test_a_failed_reclaim_is_logged(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(aggregator_module, "_owner_is_alive", lambda path: False)
    first = BoundedAggregator(max_unique_in_memory=1, temp_dir=str(tmp_path))
    first.extend([("aa", 1), ("bb", 1)])
    _deny_removal(monkeypatch)
    first.close()

    BoundedAggregator(temp_dir=str(tmp_path)).close()

    assert f"in {tmp_path} could not be removed" in caplog.text


@pytest.mark.parametrize("content", ['{"pid":99999999999999999999}', "[" * 100_000])
def test_a_corrupt_marker_does_not_stop_later_runs(tmp_path, content):
    (tmp_path / "owner-bad.json").write_text(content)

    BoundedAggregator(temp_dir=str(tmp_path)).close()

    assert os.listdir(tmp_path) == []


def test_a_half_written_marker_of_a_dead_run_is_removed(tmp_path, monkeypatch):
    stray = tmp_path / "owner-99-abc.json.partial"
    stray.write_text("")
    os.utime(stray, (0, 0))
    fresh = tmp_path / "owner-98-abc.json.partial"
    fresh.write_text("")

    BoundedAggregator(temp_dir=str(tmp_path)).close()

    assert os.listdir(tmp_path) == [fresh.name]


def test_an_unremovable_legacy_file_is_logged(tmp_path, monkeypatch, caplog):
    legacy = tmp_path / "run-000001.tsv"
    legacy.write_text("aa\t1\t1\n")
    os.utime(legacy, (0, 0))
    _deny_removal(monkeypatch)

    BoundedAggregator(temp_dir=str(tmp_path)).close()

    assert f"in {tmp_path} could not be removed" in caplog.text


def test_a_listing_failure_during_reclaim_does_not_stop_the_run(tmp_path, monkeypatch):
    monkeypatch.setattr(aggregator_module, "_owner_is_alive", lambda path: False)
    (tmp_path / "owner-dead.json").write_text("{}")
    real_listdir = os.listdir
    calls = []

    def listdir(path):
        calls.append(path)
        if len(calls) > 1:
            raise PermissionError(13, "Permission denied")
        return real_listdir(path)

    monkeypatch.setattr(os, "listdir", listdir)

    BoundedAggregator(temp_dir=str(tmp_path)).close()

    assert (tmp_path / "owner-dead.json").exists()
