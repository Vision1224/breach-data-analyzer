"""Integration tests: bounded memory, spill/merge scale and reproducibility."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from breach_analyzer.analysis import AnalysisOptions, analyze
from breach_analyzer.generator import DatasetSpec, write_dataset
from breach_analyzer.reporting import render_json
from breach_analyzer.schema import validate_report


@pytest.fixture(scope="module")
def large_dataset(tmp_path_factory) -> Path:
    directory = tmp_path_factory.mktemp("large")
    path = directory / "large.txt"
    write_dataset(
        str(path),
        DatasetSpec(
            seed=20260101,
            unique=20_000,
            observations=400_000,
            duplicate_rate=0.1,
            malformed_rate=0.02,
            plaintext_rate=0.0,
            distribution="lognormal",
        ),
    )
    return path


def test_bounded_memory_holds_on_a_large_dataset(large_dataset: Path) -> None:
    report = analyze(
        AnalysisOptions(
            paths=[str(large_dataset)],
            max_unique_in_memory=500,
            top_k=5,
            deterministic=True,
        )
    )
    aggregation = report["aggregation"]
    assert aggregation["unique_hashes"] == 20_000
    assert aggregation["peak_buffer_entries"] <= 500
    assert aggregation["spills"] >= 39
    assert aggregation["bytes_spilled"] > 0
    assert report["parsing"]["records"] == 22_000
    validate_report(report)


def test_spill_count_scales_with_cap_but_results_do_not(large_dataset: Path) -> None:
    small_cap = analyze(
        AnalysisOptions(paths=[str(large_dataset)], max_unique_in_memory=250, deterministic=True)
    )
    big_cap = analyze(
        AnalysisOptions(paths=[str(large_dataset)], max_unique_in_memory=50_000, deterministic=True)
    )
    assert small_cap["aggregation"]["spills"] > big_cap["aggregation"]["spills"] == 0
    assert small_cap["frequency"] == big_cap["frequency"]
    assert (
        small_cap["aggregation"]["unique_hashes"] == big_cap["aggregation"]["unique_hashes"]
    )
    assert (
        small_cap["aggregation"]["total_observations"]
        == big_cap["aggregation"]["total_observations"]
    )


def test_multi_round_merge_at_scale(large_dataset: Path) -> None:
    report = analyze(
        AnalysisOptions(
            paths=[str(large_dataset)],
            max_unique_in_memory=200,
            merge_fan_in=2,
            deterministic=True,
        )
    )
    assert report["aggregation"]["merge_rounds"] >= 1
    assert report["aggregation"]["unique_hashes"] == 20_000


def test_report_is_byte_stable_across_runs(large_dataset: Path) -> None:
    options = AnalysisOptions(
        paths=[str(large_dataset)], max_unique_in_memory=1000, deterministic=True
    )
    first = render_json(analyze(options))
    second = render_json(analyze(options))
    assert first == second


def test_cli_reports_bounded_memory_and_peak_rss(
    run_cli, large_dataset: Path, tmp_path: Path
) -> None:
    output = tmp_path / "report.json"
    result = run_cli(
        "analyze",
        str(large_dataset),
        "--max-memory-keys",
        "250",
        "--report-format",
        "json",
        "--output",
        str(output),
        "--quiet",
    )
    assert result.returncode == 0
    report = json.loads(output.read_text())
    assert report["aggregation"]["peak_buffer_entries"] <= 250
    assert report["aggregation"]["spills"] > 0
    peak = report["run"]["peak_rss_bytes"]
    assert peak is not None and peak > 0
    assert peak < 512 * 1024 * 1024


def test_multiple_inputs_and_formats_together(tmp_path: Path, fixtures_dir: Path) -> None:
    report = analyze(
        AnalysisOptions(
            paths=[
                str(fixtures_dir / "small.txt"),
                str(fixtures_dir / "formats/whitespace.txt"),
                str(fixtures_dir / "small.txt.gz"),
            ],
            deterministic=True,
        )
    )
    assert len(report["inputs"]) == 3
    assert report["parsing"]["records"] == 90
    assert set(report["parsing"]["formats_detected"]) == {"colon", "whitespace"}
    assert any("different record layouts" in warning for warning in report["warnings"])
    validate_report(report)


def test_analysis_is_deterministic_for_generated_data(tmp_path: Path) -> None:
    paths = []
    for name in ("a.txt", "b.txt"):
        path = tmp_path / name
        write_dataset(
            str(path),
            DatasetSpec(seed=555, unique=200, observations=4000, malformed_rate=0.03),
        )
        paths.append(path)
    options = AnalysisOptions(paths=[str(p) for p in paths], deterministic=True)
    first = render_json(analyze(options))
    second = render_json(analyze(options))
    assert first == second
