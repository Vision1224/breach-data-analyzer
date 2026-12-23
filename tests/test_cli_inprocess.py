"""In-process CLI tests.

``test_cli.py`` exercises the installed entry point in a subprocess, which proves
the real exit codes but hides the module from coverage. These tests call
``cli.main`` directly for the same paths, so the argument plumbing, report
routing and error translation are all measured.
"""

from __future__ import annotations

import json
import runpy
import sys
from pathlib import Path

import pytest

from breach_analyzer import cli


def test_analyze_defaults_to_text_on_stdout(fixtures_dir: Path, capsys) -> None:
    code = cli.main(["analyze", str(fixtures_dir / "small.txt"), "--quiet"])
    out = capsys.readouterr()
    assert code == 0
    assert "OFFLINE HASH-FREQUENCY REPORT" in out.out
    assert out.err == ""


def test_analyze_json_to_stdout(fixtures_dir: Path, capsys) -> None:
    code = cli.main(
        ["analyze", str(fixtures_dir / "small.txt"), "--report-format", "json", "--quiet"]
    )
    report = json.loads(capsys.readouterr().out)
    assert code == 0
    assert report["schema_version"] == "1.0"


def test_analyze_markdown_to_file(fixtures_dir: Path, tmp_path: Path, capsys) -> None:
    target = tmp_path / "report.md"
    code = cli.main(
        [
            "analyze",
            str(fixtures_dir / "duplicates.txt"),
            "--report-format",
            "markdown",
            "--output",
            str(target),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert target.read_text().startswith("# Offline hash-frequency analysis report")
    assert "wrote markdown report" in captured.err
    assert "scope:" in captured.err
    assert captured.out == ""


def test_analyze_report_dir_writes_three_formats(
    fixtures_dir: Path, tmp_path: Path, capsys
) -> None:
    out_dir = tmp_path / "reports"
    code = cli.main(
        [
            "analyze",
            str(fixtures_dir / "duplicates.txt"),
            "--report-dir",
            str(out_dir),
            "--report-format",
            "json",
            "--quiet",
        ]
    )
    assert code == 0
    assert {path.name for path in out_dir.iterdir()} == {
        "report.json",
        "report.md",
        "report.txt",
    }
    assert json.loads(capsys.readouterr().out)["schema_version"] == "1.0"


def test_analyze_unsafe_input_is_refused(fixtures_dir: Path, capsys) -> None:
    code = cli.main(["analyze", str(fixtures_dir / "plaintext_guard.txt"), "--quiet"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_UNSAFE
    assert "refused" in captured.err
    assert "NotARealPassword" not in captured.err
    assert captured.out == ""


def test_analyze_unsafe_input_can_be_downgraded(fixtures_dir: Path) -> None:
    code = cli.main(
        [
            "analyze",
            str(fixtures_dir / "plaintext_guard.txt"),
            "--no-fail-on-unsafe",
            "--max-malformed-ratio",
            "1.0",
            "--quiet",
        ]
    )
    assert code == 0


def test_analyze_threshold_breach_returns_two(fixtures_dir: Path, capsys) -> None:
    code = cli.main(
        [
            "analyze",
            str(fixtures_dir / "malformed.txt"),
            "--max-malformed-ratio",
            "0.05",
            "--quiet",
        ]
    )
    captured = capsys.readouterr()
    assert code == cli.EXIT_THRESHOLD
    assert "exceeds threshold" in captured.err
    assert "FAIL" in captured.out


def test_analyze_missing_path_returns_one(capsys, tmp_path: Path) -> None:
    code = cli.main(["analyze", str(tmp_path / "nope.txt"), "--quiet"])
    assert code == cli.EXIT_ERROR
    assert "input not found" in capsys.readouterr().err


def test_analyze_invalid_option_returns_one(fixtures_dir: Path, capsys) -> None:
    code = cli.main(
        ["analyze", str(fixtures_dir / "small.txt"), "--max-memory-keys", "0", "--quiet"]
    )
    assert code == cli.EXIT_ERROR
    assert "max_unique_in_memory" in capsys.readouterr().err


def test_generate_summary_is_json(tmp_path: Path, capsys) -> None:
    target = tmp_path / "data.txt"
    code = cli.main(["generate", "--out", str(target), "--unique", "20", "--seed", "9", "--quiet"])
    summary = json.loads(capsys.readouterr().out)
    assert code == 0
    assert summary["unique"] == 20
    assert target.exists()


def test_generate_reports_errors(tmp_path: Path, capsys) -> None:
    code = cli.main(
        ["generate", "--out", str(tmp_path / "x.txt"), "--unique", "0", "--quiet"]
    )
    assert code == cli.EXIT_ERROR
    assert capsys.readouterr().err


def test_validate_report_ok(fixtures_dir: Path, tmp_path: Path, capsys) -> None:
    target = tmp_path / "r.json"
    cli.main(
        [
            "analyze",
            str(fixtures_dir / "small.txt"),
            "--deterministic",
            "--report-format",
            "json",
            "--output",
            str(target),
            "--quiet",
        ]
    )
    capsys.readouterr()
    code = cli.main(["validate-report", str(target)])
    assert code == 0
    assert "conforms to" in capsys.readouterr().out


def test_validate_report_failure_lists_violations(tmp_path: Path, capsys) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text(json.dumps({"schema_version": "1.0", "extra": 1}))
    code = cli.main(["validate-report", str(broken)])
    captured = capsys.readouterr()
    assert code == cli.EXIT_INVALID_REPORT
    assert "missing required property" in captured.err


def test_validate_report_rejects_non_json(tmp_path: Path, capsys) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    code = cli.main(["validate-report", str(broken)])
    assert code == cli.EXIT_INVALID_REPORT
    assert "not valid JSON" in capsys.readouterr().err


def test_version_reports_versions(capsys) -> None:
    code = cli.main(["version"])
    out = capsys.readouterr().out
    assert code == 0
    assert "breach-analyzer 1.0.0" in out
    assert "report schema 1.0" in out


def test_no_subcommand_is_a_usage_error(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main([])
    assert excinfo.value.code == cli.EXIT_ERROR
    assert "usage:" in capsys.readouterr().err


def test_scope_banner_respects_quiet(fixtures_dir: Path, capsys) -> None:
    cli.main(["analyze", str(fixtures_dir / "small.txt")])
    assert "scope:" in capsys.readouterr().err
    cli.main(["analyze", str(fixtures_dir / "small.txt"), "--quiet"])
    assert "scope:" not in capsys.readouterr().err


def test_module_entry_point(fixtures_dir: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        sys, "argv", ["breach-analyzer", "analyze", str(fixtures_dir / "small.txt"), "--quiet"]
    )
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("breach_analyzer", run_name="__main__")
    assert excinfo.value.code == 0
    assert "OFFLINE HASH-FREQUENCY REPORT" in capsys.readouterr().out
