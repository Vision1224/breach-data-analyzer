"""End-to-end pipeline tests against the committed fixtures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from breach_analyzer.analysis import AnalysisOptions, analyze
from breach_analyzer.errors import ConfigurationError, InputError, UnsafeInputError
from breach_analyzer.parsing import RecordFormat
from breach_analyzer.reporting import render_json, render_markdown, render_text
from breach_analyzer.schema import validate_report


def analyse(*paths: Path, **kwargs) -> dict:
    return analyze(AnalysisOptions(paths=[str(path) for path in paths], **kwargs))


def test_single_file_statistics(fixtures_dir: Path) -> None:
    report = analyse(fixtures_dir / "small.txt", deterministic=True)
    assert report["parsing"]["records"] == 40
    assert report["parsing"]["observations"] == sum(range(1, 41))
    assert report["aggregation"]["unique_hashes"] == 40
    assert report["aggregation"]["duplicate_records"] == 0
    assert report["aggregation"]["duplicate_ratio"] == 0.0
    assert report["frequency"]["min_count"] == 1
    assert report["frequency"]["max_count"] == 40
    validate_report(report)


def test_duplicate_aggregation_within_a_file(fixtures_dir: Path) -> None:
    report = analyse(fixtures_dir / "duplicates.txt", deterministic=True)
    assert report["aggregation"]["unique_hashes"] == 10
    assert report["aggregation"]["total_observations"] == 58
    assert report["aggregation"]["duplicate_records"] == 6
    assert report["aggregation"]["duplicate_ratio"] == pytest.approx(6 / 16, abs=1e-6)
    assert report["aggregation"]["observations_per_unique"] == pytest.approx(5.8, abs=1e-6)
    assert report["aggregation"]["duplicate_events"] >= 6


def test_duplicate_aggregation_across_files(fixtures_dir: Path) -> None:
    report = analyse(
        fixtures_dir / "overlap_a.txt", fixtures_dir / "overlap_b.txt", deterministic=True
    )
    assert report["aggregation"]["unique_hashes"] == 6
    assert report["aggregation"]["total_observations"] == 32
    assert report["aggregation"]["duplicate_records"] == 2
    assert len(report["inputs"]) == 2
    assert report["aggregation"]["duplicate_events"] == 2


def test_malformed_fixture_is_fully_classified(fixtures_dir: Path) -> None:
    report = analyse(fixtures_dir / "malformed.txt", deterministic=True)
    reasons = report["parsing"]["malformed_by_reason"]
    assert report["parsing"]["records"] == 3
    for expected in (
        "missing_count",
        "non_integer_count",
        "negative_count",
        "zero_count",
        "too_many_fields",
        "plaintext_suspected",
        "invalid_hash_length",
        "count_too_large",
        "line_too_long",
        "binary_content",
        "invalid_encoding",
    ):
        assert reasons.get(expected) == 1, expected
    assert report["status"]["threshold_exceeded"] is True
    assert report["status"]["result"] == "fail"


def test_malformed_threshold_can_be_relaxed(fixtures_dir: Path) -> None:
    report = analyse(fixtures_dir / "malformed.txt", deterministic=True, max_malformed_ratio=0.99)
    assert report["status"]["result"] == "pass"


def test_privacy_guard_refuses_plaintext_input(fixtures_dir: Path) -> None:
    with pytest.raises(UnsafeInputError) as excinfo:
        analyse(fixtures_dir / "plaintext_guard.txt")
    message = str(excinfo.value)
    assert "synthetic hash-frequency datasets" in message
    assert "NotARealPassword" not in message


def test_privacy_guard_can_be_downgraded(fixtures_dir: Path) -> None:
    report = analyse(fixtures_dir / "plaintext_guard.txt", fail_on_unsafe=False, deterministic=True)
    assert report["privacy"]["plaintext_candidates_rejected"] == 5
    assert report["aggregation"]["unique_hashes"] == 1
    assert any("privacy guard" in warning for warning in report["warnings"])


def test_formats_are_autodetected(fixtures_dir: Path) -> None:
    for name, expected in (
        ("formats/whitespace.txt", "whitespace"),
        ("formats/hash_counts.csv", "csv"),
        ("formats/plain_hashes.txt", "plain"),
        ("small.txt", "colon"),
    ):
        report = analyse(fixtures_dir / name, deterministic=True)
        assert report["inputs"][0]["format_detected"] == expected
        assert report["parsing"]["records"] == 10 if "formats" in name else 40


def test_gzip_input_matches_plain_input(fixtures_dir: Path) -> None:
    plain = analyse(fixtures_dir / "small.txt", deterministic=True)
    packed = analyse(fixtures_dir / "small.txt.gz", deterministic=True)
    assert plain["frequency"] == packed["frequency"]
    assert packed["inputs"][0]["sha256"] == plain["inputs"][0]["sha256"]
    assert packed["inputs"][0]["size_bytes"] < plain["inputs"][0]["size_bytes"]


def test_mixed_algorithms_and_uppercase_are_normalised(fixtures_dir: Path) -> None:
    report = analyse(fixtures_dir / "mixed_algorithms.txt", deterministic=True)
    assert set(report["parsing"]["hash_algorithms"]) == {"md5", "sha1", "sha256"}
    upper = analyse(fixtures_dir / "uppercase.txt", deterministic=True)
    assert upper["parsing"]["uppercase_normalised"] == 8
    assert any("lower-cased" in warning for warning in upper["warnings"])


def test_top_hashes_are_masked_by_default(fixtures_dir: Path) -> None:
    report = analyse(fixtures_dir / "small.txt", deterministic=True, top_k=3)
    top = report["frequency"]["top_hashes"]
    assert len(top) == 3
    assert top[0]["count"] == 40
    assert "hash" not in top[0]
    assert top[0]["hash_prefix"].endswith("\u2026")
    assert report["privacy"]["digests_masked"] is True


def test_full_hashes_can_be_opted_in(fixtures_dir: Path) -> None:
    report = analyse(
        fixtures_dir / "small.txt", deterministic=True, top_k=1, include_full_hashes=True
    )
    item = report["frequency"]["top_hashes"][0]
    assert len(item["hash"]) == 40
    assert report["privacy"]["digests_masked"] is False


def test_deterministic_reports_are_byte_identical(fixtures_dir: Path) -> None:
    first = render_json(analyse(fixtures_dir / "duplicates.txt", deterministic=True))
    second = render_json(analyse(fixtures_dir / "duplicates.txt", deterministic=True))
    assert first == second
    assert json.loads(first)["run"]["generated_at"] is None


def test_non_deterministic_report_records_time_and_memory(fixtures_dir: Path) -> None:
    report = analyse(fixtures_dir / "small.txt")
    assert report["run"]["generated_at"] is not None
    assert report["run"]["duration_seconds"] is not None
    assert report["run"]["peak_rss_bytes"] is None or report["run"]["peak_rss_bytes"] > 0


def test_spilled_and_in_memory_runs_agree(fixtures_dir: Path) -> None:
    spilled = analyse(fixtures_dir / "small.txt", deterministic=True, max_unique_in_memory=3)
    memory = analyse(fixtures_dir / "small.txt", deterministic=True, max_unique_in_memory=100_000)
    assert spilled["frequency"] == memory["frequency"]
    assert spilled["aggregation"]["spills"] > 0
    assert spilled["aggregation"]["peak_buffer_entries"] <= 3
    assert memory["aggregation"]["spills"] == 0


def test_multi_round_merge(fixtures_dir: Path) -> None:
    report = analyse(
        fixtures_dir / "small.txt", deterministic=True, max_unique_in_memory=2, merge_fan_in=2
    )
    assert report["aggregation"]["merge_rounds"] >= 1
    assert report["aggregation"]["unique_hashes"] == 40


def test_record_format_override(fixtures_dir: Path) -> None:
    report = analyse(
        fixtures_dir / "formats/whitespace.txt",
        deterministic=True,
        record_format=RecordFormat.WHITESPACE,
    )
    assert report["parsing"]["records"] == 10


def test_missing_input_raises(tmp_path: Path) -> None:
    with pytest.raises(InputError):
        analyse(tmp_path / "nope.txt")


def test_invalid_options_raise() -> None:
    with pytest.raises(ConfigurationError):
        AnalysisOptions(paths=[]).validate()
    with pytest.raises(ConfigurationError):
        AnalysisOptions(paths=["x"], max_unique_in_memory=0).validate()
    with pytest.raises(ConfigurationError):
        AnalysisOptions(paths=["x"], top_k=-1).validate()
    with pytest.raises(ConfigurationError):
        AnalysisOptions(paths=["x"], max_malformed_ratio=2.0).validate()


def test_empty_input_produces_zero_report(tmp_path: Path) -> None:
    path = tmp_path / "empty.txt"
    path.write_bytes(b"")
    report = analyse(path, deterministic=True)
    assert report["parsing"]["records"] == 0
    assert report["aggregation"]["unique_hashes"] == 0
    assert report["frequency"]["quantile_method"] == "none"
    assert any("no valid records" in warning for warning in report["warnings"])
    validate_report(report)


@pytest.mark.parametrize(
    "content",
    [b"", b"\n\n", b"00000000000000000000000000000001:-1\n"],
    ids=["zero-bytes", "blank", "rejected"],
)
def test_a_file_that_contributes_nothing_is_named(tmp_path: Path, content: bytes) -> None:
    good, hollow = tmp_path / "good.txt", tmp_path / "hollow.txt"
    good.write_text("".join(f"{i:032x}:3\n" for i in range(1, 9)), encoding="ascii")
    hollow.write_bytes(content)
    report = analyze(AnalysisOptions(paths=[str(good), str(hollow)], deterministic=True))
    named = [w for w in report["warnings"] if "no valid records" in w]
    assert len(named) == 1 and "hollow.txt" in named[0]
    validate_report(report)


def test_empty_input_is_not_called_rejected(tmp_path: Path) -> None:
    path = tmp_path / "empty.txt"
    path.write_bytes(b"")
    warnings = analyse(path, deterministic=True)["warnings"]
    assert not any("rejected" in w for w in warnings)


def test_every_hollow_file_is_named_when_all_are_empty(tmp_path: Path) -> None:
    paths = [tmp_path / "x.txt", tmp_path / "y.txt"]
    for path in paths:
        path.write_bytes(b"")
    warnings = analyze(AnalysisOptions(paths=[str(p) for p in paths]))["warnings"]
    assert sum("no valid records in" in w for w in warnings) == 2


def test_a_hostile_file_name_in_a_warning_is_inert(tmp_path: Path) -> None:
    good = tmp_path / "good.txt"
    good.write_text(f"{1:032x}:3\n", encoding="ascii")
    hollow = tmp_path / "a\n## FAKE\n<img src=x>\x1b[2J `b`"
    hollow.write_bytes(b"")
    report = analyze(AnalysisOptions(paths=[str(good), str(hollow)]))
    for rendered in (render_text(report), render_markdown(report)):
        assert "\x1b" not in rendered and "\n## FAKE" not in rendered
        assert "nothing to these figures" in rendered
    assert "<img" not in render_markdown(report)


def test_a_name_that_quotes_another_input_is_still_escaped(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    hostile = "x in good.txt; <img src=y> [c](http:e)"
    Path("good.txt").write_text(f"{1:032x}:3\n", encoding="ascii")
    Path(hostile).write_bytes(b"")
    rendered = render_markdown(analyze(AnalysisOptions(paths=["good.txt", hostile])))
    warnings = rendered.split("### Warnings")[1]
    assert "<img" not in warnings and "`x in good.txt;" in warnings
