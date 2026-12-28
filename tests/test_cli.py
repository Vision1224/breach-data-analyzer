"""Subprocess-level tests for the command-line interface and exit codes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from breach_analyzer.cli import (
    EXIT_ERROR,
    EXIT_INVALID_REPORT,
    EXIT_OK,
    EXIT_THRESHOLD,
    EXIT_UNSAFE,
)


def test_version_command(run_cli) -> None:
    result = run_cli("version")
    assert result.returncode == EXIT_OK
    assert "breach-analyzer 1.0.0" in result.stdout
    assert "report schema 1.0" in result.stdout
    assert "synthetic" in result.stdout


def test_help_lists_subcommands(run_cli) -> None:
    result = run_cli("--help")
    assert result.returncode == EXIT_OK
    for command in ("analyze", "generate", "validate-report", "version"):
        assert command in result.stdout


def test_missing_subcommand_exits_with_error_code(run_cli) -> None:
    result = run_cli()
    assert result.returncode == EXIT_ERROR
    assert "usage:" in result.stderr


def test_analyze_prints_text_report(run_cli, fixtures_dir: Path) -> None:
    result = run_cli("analyze", str(fixtures_dir / "small.txt"), "--quiet")
    assert result.returncode == EXIT_OK
    assert "OFFLINE HASH-FREQUENCY REPORT" in result.stdout
    assert "PASS" in result.stdout


def test_analyze_emits_valid_json(run_cli, fixtures_dir: Path) -> None:
    result = run_cli(
        "analyze", str(fixtures_dir / "small.txt"), "--report-format", "json", "--quiet"
    )
    assert result.returncode == EXIT_OK
    report = json.loads(result.stdout)
    assert report["schema_version"] == "1.0"
    assert report["parsing"]["records"] == 40


def test_analyze_writes_all_reports_to_directory(
    run_cli, fixtures_dir: Path, tmp_path: Path
) -> None:
    out = tmp_path / "reports"
    result = run_cli(
        "analyze",
        str(fixtures_dir / "small.txt"),
        "--report-dir",
        str(out),
        "--output",
        str(tmp_path / "custom.json"),
        "--report-format",
        "json",
    )
    assert result.returncode == EXIT_OK
    assert sorted(path.name for path in out.iterdir()) == ["report.json", "report.md", "report.txt"]
    assert json.loads((out / "report.json").read_text())["aggregation"]["unique_hashes"] == 40
    assert (out / "report.md").read_text().startswith("# Offline hash-frequency analysis report")
    assert "wrote json report" in result.stderr
    assert json.loads((tmp_path / "custom.json").read_text())["schema_version"] == "1.0"


def test_analyze_exits_two_when_threshold_exceeded(run_cli, fixtures_dir: Path) -> None:
    result = run_cli(
        "analyze",
        str(fixtures_dir / "malformed.txt"),
        "--max-malformed-ratio",
        "0.1",
        "--quiet",
    )
    assert result.returncode == EXIT_THRESHOLD
    assert "exceeds threshold" in result.stderr


def test_analyze_refuses_plaintext_input(run_cli, fixtures_dir: Path) -> None:
    result = run_cli("analyze", str(fixtures_dir / "plaintext_guard.txt"), "--quiet")
    assert result.returncode == EXIT_UNSAFE
    assert "refused" in result.stderr
    assert "NotARealPassword" not in result.stderr


def test_analyze_missing_file_exits_one(run_cli, tmp_path: Path) -> None:
    result = run_cli("analyze", str(tmp_path / "absent.txt"), "--quiet")
    assert result.returncode == EXIT_ERROR
    assert "input not found" in result.stderr


def test_analyze_truncated_gzip_reports_input_error(run_cli, tmp_path: Path) -> None:
    import gzip

    payload = gzip.compress(("a" * 40 + ":5\n").encode())
    path = tmp_path / "truncated.txt.gz"
    path.write_bytes(payload[:-8])
    result = run_cli("analyze", str(path), "--quiet")
    assert result.returncode == EXIT_ERROR
    assert "error:" in result.stderr
    assert "Traceback" not in result.stderr


def test_analyze_rejects_invalid_option_values(run_cli, fixtures_dir: Path) -> None:
    result = run_cli(
        "analyze", str(fixtures_dir / "small.txt"), "--max-memory-keys", "0", "--quiet"
    )
    assert result.returncode == EXIT_ERROR
    assert "max_unique_in_memory" in result.stderr


def test_generate_then_analyze_round_trip(run_cli, tmp_path: Path) -> None:
    dataset = tmp_path / "synthetic.txt"
    generated = run_cli(
        "generate",
        "--out",
        str(dataset),
        "--unique",
        "60",
        "--observations",
        "600",
        "--seed",
        "1234",
        "--quiet",
    )
    assert generated.returncode == EXIT_OK
    summary = json.loads(generated.stdout)
    assert summary["unique"] == 60

    analyzed = run_cli("analyze", str(dataset), "--report-format", "json", "--quiet")
    assert analyzed.returncode == EXIT_OK
    report = json.loads(analyzed.stdout)
    assert report["aggregation"]["unique_hashes"] == 60
    assert report["aggregation"]["total_observations"] == summary["observations"]


def test_generate_is_reproducible(run_cli, tmp_path: Path) -> None:
    first = tmp_path / "a.txt"
    second = tmp_path / "b.txt"
    for target in (first, second):
        result = run_cli(
            "generate", "--out", str(target), "--unique", "30", "--seed", "77", "--quiet"
        )
        assert result.returncode == EXIT_OK
    assert first.read_bytes() == second.read_bytes()


def test_validate_report_accepts_generated_report(
    run_cli, fixtures_dir: Path, tmp_path: Path
) -> None:
    report_path = tmp_path / "report.json"
    run_cli(
        "analyze",
        str(fixtures_dir / "duplicates.txt"),
        "--report-format",
        "json",
        "--output",
        str(report_path),
        "--deterministic",
        "--quiet",
    )
    result = run_cli("validate-report", str(report_path))
    assert result.returncode == EXIT_OK
    assert "conforms to" in result.stdout


def test_validate_report_rejects_broken_document(run_cli, tmp_path: Path) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text(json.dumps({"schema_version": "1.0"}))
    result = run_cli("validate-report", str(broken))
    assert result.returncode == EXIT_INVALID_REPORT
    assert "missing required property" in result.stderr


def test_validate_report_reads_stdin(run_cli, fixtures_dir: Path) -> None:
    generated = run_cli(
        "analyze", str(fixtures_dir / "small.txt"), "--report-format", "json", "--quiet"
    )
    result = run_cli("validate-report", "-", stdin=generated.stdout)
    assert result.returncode == EXIT_OK
    assert "<stdin>" in result.stdout


def test_scope_banner_is_printed_unless_quiet(run_cli, fixtures_dir: Path) -> None:
    noisy = run_cli("analyze", str(fixtures_dir / "small.txt"))
    assert "scope:" in noisy.stderr
    quiet = run_cli("analyze", str(fixtures_dir / "small.txt"), "--quiet")
    assert "scope:" not in quiet.stderr


@pytest.mark.parametrize("command", ["analyze", "generate"])
def test_commands_have_help(run_cli, command: str) -> None:
    result = run_cli(command, "--help")
    assert result.returncode == EXIT_OK
    assert "--quiet" in result.stdout
