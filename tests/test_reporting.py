"""Tests for report assembly, rendering and schema validation."""

from __future__ import annotations

import json
from typing import Any, Dict

import pytest

from breach_analyzer import REPORT_SCHEMA_VERSION, __version__
from breach_analyzer.analysis import AnalysisOptions, analyze
from breach_analyzer.errors import ReportValidationError
from breach_analyzer.reporting import assemble_report, render, render_json
from breach_analyzer.schema import load_schema, validate_report


def make_report() -> Dict[str, Any]:
    return assemble_report(
        schema_version=REPORT_SCHEMA_VERSION,
        tool_version=__version__,
        deterministic=True,
        generated_at=None,
        duration_seconds=None,
        peak_rss=None,
        parameters={
            "record_format": "colon",
            "max_line_bytes": 4096,
            "max_count": 2**63 - 1,
            "strict_hashes": True,
            "max_unique_in_memory": 10,
            "merge_fan_in": 32,
            "top_k": 2,
            "include_full_hashes": False,
            "deterministic": True,
        },
        inputs=[
            {
                "path": "fixtures/small.txt",
                "size_bytes": 1234,
                "sha256": "0" * 64,
                "format_detected": "colon",
                "lines_read": 3,
                "blank_lines": 0,
                "header_lines": 0,
                "records": 3,
                "observations": 6,
                "malformed_total": 0,
                "malformed_by_reason": {},
                "hash_algorithms": {"sha1": 3},
                "bytes_read": 1234,
                "max_line_bytes": 42,
                "plaintext_candidates": 0,
                "uppercase_normalised": 0,
                "issues": [],
            }
        ],
        parsing={
            "lines_read": 3,
            "blank_lines": 0,
            "header_lines": 0,
            "records": 3,
            "observations": 6,
            "malformed_total": 0,
            "malformed_by_reason": {},
            "hash_algorithms": {"sha1": 3},
            "bytes_read": 1234,
            "max_line_bytes": 42,
            "plaintext_candidates": 0,
            "uppercase_normalised": 0,
        },
        formats_detected=["colon"],
        aggregation={
            "unique_hashes": 2,
            "total_observations": 6,
            "duplicate_records": 1,
            "duplicate_ratio": 0.333333,
            "observations_per_unique": 3.0,
            "duplicate_groups": 1,
            "duplicate_events": 1,
            "spills": 1,
            "runs_created": 1,
            "merge_rounds": 0,
            "peak_buffer_entries": 2,
            "bytes_spilled": 20,
            "memory_bound_entries": 10,
            "merge_fan_in": 32,
        },
        frequency={
            "unique_hashes": 2,
            "total_observations": 6,
            "min_count": 1,
            "max_count": 5,
            "mean_count": 3.0,
            "median_count": 1.0,
            "p90_count": 5.0,
            "p95_count": 5.0,
            "p99_count": 5.0,
            "stddev_count": 2.0,
            "coefficient_of_variation": 0.666667,
            "gini": 0.333333,
            "entropy_bits": 0.65,
            "effective_unique": 1.57,
            "hhi": 7222.2222,
            "top_k_share": 0.833333,
            "top_k": 2,
            "quantile_method": "exact_nearest_rank",
            "distribution_detail": "exact",
            "distinct_count_values": 2,
            "histogram": [{"lower": 1, "upper": 1, "keys": 1, "label": "1"}],
        },
        top_hashes=[
            {"rank": 1, "hash_prefix": "aaaaaa\u2026", "count": 5, "share": 0.833333},
            {"rank": 2, "hash_prefix": "bbbbbb\u2026", "count": 1, "share": 0.166667},
        ],
        privacy={
            "mode": "strict-hashes",
            "plaintext_candidates_rejected": 0,
            "plaintext_tokens_aggregated": False,
            "digests_masked": True,
            "mask_visible_characters": 6,
            "external_lookups_performed": 0,
            "network_access": "none (fully offline)",
            "credential_cracking": "not implemented",
            "raw_record_content_in_report": False,
            "inputs_are_synthetic": True,
            "files_scanned": 1,
        },
        status={
            "malformed_ratio": 0.0,
            "malformed_threshold": 0.5,
            "threshold_exceeded": False,
            "records_parsed": 3,
            "result": "pass",
        },
        warnings=[],
    )


def test_assembled_report_validates() -> None:
    validate_report(make_report())


def test_json_rendering_is_stable_and_sorted() -> None:
    report = make_report()
    first = render_json(report)
    second = render_json(report)
    assert first == second
    parsed = json.loads(first)
    assert parsed["schema_version"] == REPORT_SCHEMA_VERSION
    assert list(parsed) == sorted(parsed)


def test_text_rendering_contains_key_sections() -> None:
    text = render(make_report(), "text")
    headings = ("INPUTS", "PARSING", "AGGREGATION", "FREQUENCY DISTRIBUTION")
    for heading in (*headings, "PRIVACY", "STATUS"):
        assert heading in text
    assert "PASS" in text
    assert "aaaaaa\u2026" in text


def test_markdown_rendering_contains_tables() -> None:
    markdown = render(make_report(), "markdown")
    assert markdown.startswith("# Offline hash-frequency analysis report")
    assert "| Metric | Value |" in markdown
    assert "**PASS**" in markdown


def test_unknown_render_format_raises() -> None:
    with pytest.raises(ValueError):
        render(make_report(), "yaml")


def test_schema_loads_from_package() -> None:
    schema = load_schema()
    assert schema["$id"].endswith("report.schema.json")
    assert schema["properties"]["schema_version"]["enum"] == ["1.0"]


def test_missing_required_key_is_reported() -> None:
    report = make_report()
    del report["aggregation"]
    with pytest.raises(ReportValidationError) as excinfo:
        validate_report(report)
    assert any(
        "missing required property 'aggregation'" in item
        for item in excinfo.value.violations
    )


def test_wrong_type_is_reported() -> None:
    report = make_report()
    report["frequency"]["gini"] = "high"
    with pytest.raises(ReportValidationError):
        validate_report(report)


def test_out_of_range_value_is_reported() -> None:
    report = make_report()
    report["status"]["malformed_ratio"] = 1.5
    with pytest.raises(ReportValidationError) as excinfo:
        validate_report(report)
    assert any("above maximum" in item for item in excinfo.value.violations)


def test_unexpected_property_is_reported() -> None:
    report = make_report()
    report["privacy"]["phone_home"] = True
    schema = load_schema()
    schema["properties"]["privacy"]["additionalProperties"] = False
    with pytest.raises(ReportValidationError):
        validate_report(report, schema)


def test_real_analysis_report_validates(fixtures_dir) -> None:
    report = analyze(AnalysisOptions(paths=[str(fixtures_dir / "small.txt")], deterministic=True))
    validate_report(report)
    assert report["aggregation"]["unique_hashes"] == 40
