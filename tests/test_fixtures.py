"""Fixture contract tests.

These assertions mirror the tables in ``fixtures/README.md``. If the fixture
generator changes, either the documentation or the tests must be updated — that
is the point.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from breach_analyzer.analysis import AnalysisOptions, analyze

CASES = [
    # file, lines, records, observations, malformed
    ("small.txt", 40, 40, 820, 0),
    ("duplicates.txt", 16, 16, 58, 0),
    ("overlap_a.txt", 4, 4, 12, 0),
    ("overlap_b.txt", 4, 4, 20, 0),
    ("mixed_algorithms.txt", 12, 12, 42, 0),
    ("uppercase.txt", 8, 8, 36, 0),
    ("formats/whitespace.txt", 10, 10, 55, 0),
    ("formats/plain_hashes.txt", 10, 10, 10, 0),
    ("plaintext_guard.txt", 6, 1, 2, 5),
]


@pytest.mark.parametrize(("name", "lines", "records", "observations", "malformed"), CASES)
def test_fixture_contract(
    fixtures_dir: Path, name: str, lines: int, records: int, observations: int, malformed: int
) -> None:
    report = analyze(
        AnalysisOptions(
            paths=[str(fixtures_dir / name)],
            deterministic=True,
            fail_on_unsafe=False,
            max_malformed_ratio=1.0,
        )
    )
    parsing = report["parsing"]
    assert parsing["lines_read"] == lines
    assert parsing["records"] == records
    assert parsing["observations"] == observations
    assert parsing["malformed_total"] == malformed


def test_malformed_fixture_covers_every_reachable_reason(fixtures_dir: Path) -> None:
    report = analyze(
        AnalysisOptions(
            paths=[str(fixtures_dir / "malformed.txt")],
            deterministic=True,
            max_malformed_ratio=1.0,
        )
    )
    expected = {
        "binary_content",
        "count_too_large",
        "invalid_encoding",
        "invalid_hash_length",
        "line_too_long",
        "missing_count",
        "negative_count",
        "non_integer_count",
        "plaintext_suspected",
        "too_many_fields",
        "zero_count",
    }
    assert set(report["parsing"]["malformed_by_reason"]) == expected


def test_csv_fixture_with_header(fixtures_dir: Path) -> None:
    report = analyze(
        AnalysisOptions(
            paths=[str(fixtures_dir / "formats/hash_counts.csv")],
            deterministic=True,
            csv_has_header=True,
        )
    )
    assert report["parsing"]["records"] == 10
    assert report["parsing"]["header_lines"] == 1
    assert report["parsing"]["malformed_total"] == 0


def test_csv_fixture_without_header_flag_counts_header_as_malformed(fixtures_dir: Path) -> None:
    report = analyze(
        AnalysisOptions(
            paths=[str(fixtures_dir / "formats/hash_counts.csv")],
            deterministic=True,
            max_malformed_ratio=1.0,
        )
    )
    assert report["parsing"]["records"] == 10
    assert report["parsing"]["malformed_total"] == 1


def test_fixtures_are_byte_reproducible(fixtures_dir: Path, tmp_path: Path) -> None:
    """Regenerating fixtures into a scratch directory must match the committed ones."""
    script = Path(__file__).resolve().parents[1] / "scripts" / "make_fixtures.py"
    env = {**os.environ, "FIXTURE_DIR": str(tmp_path)}
    subprocess.run(
        [sys.executable, str(script)],
        check=True,
        env=env,
        capture_output=True,
        cwd=str(script.parents[1]),
    )
    generated = {
        path.relative_to(tmp_path): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file()
    }
    committed = {
        path.relative_to(fixtures_dir): path.read_bytes()
        for path in fixtures_dir.rglob("*")
        if path.is_file() and path.name != "README.md"
    }
    assert generated == committed
